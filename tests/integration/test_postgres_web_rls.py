"""End-to-end HTTP integration tests against real PostgreSQL with RLS."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text

from chinescan.core.config.settings import Settings
from chinescan.core.entitlements import (
    EntitlementError,
    reserve_rate_limit,
    reserve_usage,
    usage_summary,
)
from chinescan.core.storage.postgres import PostgresRepository, postgresql_driver_url
from chinescan.core.storage.sqlite import SQLiteRepository, platform_invitations
from chinescan.core.upload_sessions import SESSION_TTL_SECONDS, STAGING_SWEEP_MARGIN_SECONDS
from chinescan.web.app import create_app

_PASSWORD_A = "Superuser-Postgres-Test-2026!a"
_PASSWORD_B = "TenantB-Owner-Postgres-2026!b"
_PASSWORD_VIEWER = "TenantB-Viewer-Postgres-2026!v"
_PASSWORD_INACTIVE = "TenantB-Inactive-Postgres-2026!i"
_PASSWORD_NO_WORKSPACE = "NoWorkspace-Postgres-Test-2026!n"
_HASHER = PasswordHasher()


def _require_postgres_urls() -> tuple[str, str]:
    backend_url = os.environ.get("CHINESCAN_TEST_POSTGRES_URL")
    admin_url = os.environ.get("CHINESCAN_TEST_POSTGRES_ADMIN_URL")
    if not backend_url or not admin_url:
        if os.environ.get("CI"):
            pytest.fail(
                "CI must set CHINESCAN_TEST_POSTGRES_URL and CHINESCAN_TEST_POSTGRES_ADMIN_URL."
            )
        pytest.skip("Set CHINESCAN_TEST_POSTGRES_URL and CHINESCAN_TEST_POSTGRES_ADMIN_URL.")
    if importlib.util.find_spec("psycopg") is None:
        if os.environ.get("CI"):
            pytest.fail("CI must install psycopg for PostgreSQL RLS integration tests.")
        pytest.skip("Install the optional postgres extra for PostgreSQL integration tests.")
    return backend_url, admin_url


@dataclass
class TwoOrgFixture:
    org_a_id: str
    user_a_id: str
    email_a: str
    password_a: str
    client_a_id: str
    engagement_a_id: str
    scan_a_id: str
    finding_a_id: str
    org_b_id: str
    user_b_id: str
    email_b: str
    password_b: str
    viewer_b_id: str
    email_viewer_b: str
    password_viewer_b: str
    viewer_org_id: str
    inactive_b_id: str
    email_inactive_b: str
    password_inactive_b: str
    no_workspace_user_id: str
    no_workspace_email: str
    no_workspace_password: str
    client_b_id: str
    engagement_b_id: str
    scan_b_id: str
    finding_b_id: str
    case_b_id: str
    report_b_id: str


@contextmanager
def _seeded_two_orgs(admin_url: str) -> Iterator[TwoOrgFixture]:
    """Seed two isolated organizations via admin connection and clean up afterwards."""
    admin_engine = create_engine(postgresql_driver_url(admin_url), pool_pre_ping=True)
    now = datetime.now(UTC).isoformat()
    suffix = uuid4().hex[:12]

    created_superuser = False
    previous_hash_a: str | None = None
    previous_status_a: str | None = None

    user_a_id = str(uuid4())
    org_a_id = str(uuid4())
    email_a = "cipherchi@proton.me"

    org_b_id = str(uuid4())
    user_b_id = str(uuid4())
    email_b = f"owner-b-{suffix}@example.test"
    viewer_b_id = str(uuid4())
    viewer_org_id = str(uuid4())
    email_viewer_b = f"viewer-b-{suffix}@example.test"
    inactive_b_id = str(uuid4())
    email_inactive_b = f"inactive-b-{suffix}@example.test"
    no_workspace_user_id = str(uuid4())
    no_workspace_email = f"no-workspace-{suffix}@example.test"

    client_a_id = str(uuid4())
    engagement_a_id = str(uuid4())
    scan_a_id = f"scan-a-{suffix}"
    finding_a_id = f"finding-a-{suffix}"

    client_b_id = str(uuid4())
    engagement_b_id = str(uuid4())
    scan_b_id = f"scan-b-{suffix}"
    finding_b_id = f"finding-b-{suffix}"
    case_b_id = f"case-b-{suffix}"
    report_b_id = f"report-b-{suffix}"

    hash_a = _HASHER.hash(_PASSWORD_A)
    hash_b = _HASHER.hash(_PASSWORD_B)
    hash_viewer = _HASHER.hash(_PASSWORD_VIEWER)
    hash_inactive = _HASHER.hash(_PASSWORD_INACTIVE)
    hash_no_workspace = _HASHER.hash(_PASSWORD_NO_WORKSPACE)

    try:
        with admin_engine.begin() as conn:
            existing_super = conn.execute(
                text(
                    """
                    SELECT u.id, u.status, o.id AS org_id
                      FROM public.users u
                      JOIN public.organizations o ON o.owner_user_id = u.id
                     WHERE u.platform_role = 'superuser'
                     LIMIT 1
                    """
                )
            ).first()
            if existing_super is not None:
                user_a_id = str(existing_super.id)
                org_a_id = str(existing_super.org_id)
                previous_status_a = str(existing_super.status)
                previous_hash_a = conn.execute(
                    text("SELECT password_hash FROM public.user_credentials WHERE user_id = :uid"),
                    {"uid": user_a_id},
                ).scalar_one_or_none()
                conn.execute(
                    text("UPDATE public.users SET status = 'active' WHERE id = :uid"),
                    {"uid": user_a_id},
                )
                conn.execute(
                    text(
                        """
                        UPDATE public.user_credentials
                           SET password_hash = :pw, updated_at = :ts
                         WHERE user_id = :uid
                        """
                    ),
                    {"uid": user_a_id, "pw": hash_a, "ts": now},
                )
                email_a = str(
                    conn.execute(
                        text("SELECT email_normalized FROM public.users WHERE id = :uid"),
                        {"uid": user_a_id},
                    ).scalar_one()
                )
            else:
                created_superuser = True
                conn.execute(
                    text(
                        """
                        INSERT INTO public.users
                            (id, email_normalized, display_name, status, platform_role,
                             auth_epoch, created_at, updated_at)
                        VALUES (:id, :email, 'Platform Superuser', 'active', 'superuser',
                                :epoch, :ts, :ts)
                        """
                    ),
                    {"id": user_a_id, "email": email_a, "epoch": uuid4().hex, "ts": now},
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO public.user_credentials
                            (user_id, password_hash, totp_enabled, totp_last_counter,
                             totp_verify_failed_at, created_at, updated_at)
                        VALUES (:uid, :pw, 0, -1, '[]'::json, :ts, :ts)
                        """
                    ),
                    {"uid": user_a_id, "pw": hash_a, "ts": now},
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO public.organizations
                            (id, name, slug, status, owner_user_id, created_at, updated_at)
                        VALUES (:id, 'ChiNeScan Administration', 'chinescan-administration',
                                'active', :owner, :ts, :ts)
                        """
                    ),
                    {"id": org_a_id, "owner": user_a_id, "ts": now},
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO public.organization_memberships
                            (id, organization_id, user_id, role, status, created_at, updated_at,
                             owner_user_id)
                        VALUES (:id, :org_id, :uid, 'owner', 'active', :ts, :ts, :uid)
                        """
                    ),
                    {"id": str(uuid4()), "org_id": org_a_id, "uid": user_a_id, "ts": now},
                )

            for uid, email, display, pw_hash in (
                (user_b_id, email_b, "Owner B", hash_b),
                (viewer_b_id, email_viewer_b, "Viewer B", hash_viewer),
                (inactive_b_id, email_inactive_b, "Inactive B", hash_inactive),
                (no_workspace_user_id, no_workspace_email, "No Workspace", hash_no_workspace),
            ):
                conn.execute(
                    text(
                        """
                        INSERT INTO public.users
                            (id, email_normalized, display_name, status, platform_role,
                             auth_epoch, created_at, updated_at)
                        VALUES (:id, :email, :display, 'active', 'user', :epoch, :ts, :ts)
                        """
                    ),
                    {
                        "id": uid,
                        "email": email,
                        "display": display,
                        "epoch": uuid4().hex,
                        "ts": now,
                    },
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO public.user_credentials
                            (user_id, password_hash, totp_enabled, totp_last_counter,
                             totp_verify_failed_at, created_at, updated_at)
                        VALUES (:uid, :pw, 0, -1, '[]'::json, :ts, :ts)
                        """
                    ),
                    {"uid": uid, "pw": pw_hash, "ts": now},
                )

            conn.execute(
                text(
                    """
                    INSERT INTO public.organizations
                        (id, name, slug, status, owner_user_id, created_at, updated_at)
                    VALUES (:id, :name, :slug, 'active', :owner, :ts, :ts)
                    """
                ),
                {
                    "id": org_b_id,
                    "name": f"Organization B {suffix}",
                    "slug": f"personal-{user_b_id.replace('-', '')[:20]}",
                    "owner": user_b_id,
                    "ts": now,
                },
            )
            for uid, role, status in (
                (user_b_id, "owner", "active"),
                (viewer_b_id, "viewer", "active"),
                (inactive_b_id, "member", "revoked"),
            ):
                conn.execute(
                    text(
                        """
                        INSERT INTO public.organization_memberships
                            (id, organization_id, user_id, role, status, created_at, updated_at,
                             owner_user_id)
                        VALUES (:id, :org_id, :uid, :role, :status, :ts, :ts, :owner)
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "org_id": org_b_id,
                        "uid": uid,
                        "owner": user_b_id,
                        "role": role,
                        "status": status,
                        "ts": now,
                    },
                )

            conn.execute(
                text(
                    """
                    INSERT INTO public.organizations
                        (id, name, slug, status, owner_user_id, created_at, updated_at)
                    VALUES (:id, 'Viewer B Personal Workspace', :slug, 'active', :owner, :ts, :ts)
                    """
                ),
                {
                    "id": viewer_org_id,
                    "slug": f"personal-{viewer_b_id.replace('-', '')[:20]}",
                    "owner": viewer_b_id,
                    "ts": now,
                },
            )
            conn.execute(
                text(
                    """
                    INSERT INTO public.organization_memberships
                        (id, organization_id, user_id, role, status, created_at, updated_at,
                         owner_user_id)
                    VALUES (:id, :org_id, :uid, 'owner', 'active', :ts, :ts, :uid)
                    """
                ),
                {"id": str(uuid4()), "org_id": viewer_org_id, "uid": viewer_b_id, "ts": now},
            )

            conn.execute(
                text(
                    """
                    INSERT INTO public.clients
                        (id, organization_id, name, description, status, created_at, updated_at,
                         owner_user_id)
                    VALUES (:id, :org_id, 'Client A', 'Org A client', 'active', :ts, :ts, :owner)
                    """
                ),
                {"id": client_a_id, "org_id": org_a_id, "ts": now, "owner": user_a_id},
            )
            conn.execute(
                text(
                    """
                    INSERT INTO public.engagements
                        (id, organization_id, client_id, name, description, status,
                         created_at, updated_at, owner_user_id)
                    VALUES (:id, :org_id, :cid, 'Engagement A', 'Org A engagement',
                            'active', :ts, :ts, :owner)
                    """
                ),
                {
                    "id": engagement_a_id,
                    "org_id": org_a_id,
                    "cid": client_a_id,
                    "ts": now,
                    "owner": user_a_id,
                },
            )

            conn.execute(
                text(
                    """
                    INSERT INTO public.clients
                        (id, organization_id, name, description, status, created_at, updated_at,
                         owner_user_id)
                    VALUES (:id, :org_id, 'Client B', 'Org B client', 'active', :ts, :ts, :owner)
                    """
                ),
                {"id": client_b_id, "org_id": org_b_id, "ts": now, "owner": user_b_id},
            )
            conn.execute(
                text(
                    """
                    INSERT INTO public.engagements
                        (id, organization_id, client_id, name, description, status,
                         created_at, updated_at, owner_user_id)
                    VALUES (:id, :org_id, :cid, 'Engagement B', 'Org B engagement',
                            'active', :ts, :ts, :owner)
                    """
                ),
                {
                    "id": engagement_b_id,
                    "org_id": org_b_id,
                    "cid": client_b_id,
                    "ts": now,
                    "owner": user_b_id,
                },
            )

            scan_a_payload = {
                "scan_id": scan_a_id,
                "target_id": "target-a",
                "started_at": now,
                "finished_at": now,
                "status": "complete",
                "scanner": "builtin-code",
                "project_types": ["python"],
                "finding_ids": [finding_a_id],
                "verdict": "leads_found",
            }
            finding_a_payload = {
                "finding_id": finding_a_id,
                "title": "Org A Seeded Finding",
                "description": "Org A seeded finding description",
                "severity": "medium",
                "category": "SAST",
                "confidence": "LIKELY",
                "verdict": "likely",
                "scanner": "builtin-code",
                "rule_id": "PY-SEED-A",
                "fingerprint": f"fp-a-{suffix}",
                "location": "src/a.py",
            }
            scan_b_payload = {
                "scan_id": scan_b_id,
                "target_id": "target-b",
                "started_at": now,
                "finished_at": now,
                "status": "complete",
                "scanner": "builtin-code",
                "project_types": ["python"],
                "finding_ids": [finding_b_id],
                "verdict": "leads_found",
            }
            finding_b_payload = {
                "finding_id": finding_b_id,
                "title": "Org B Secret Finding",
                "description": "Org B secret finding description",
                "severity": "high",
                "category": "SAST",
                "confidence": "CONFIRMED",
                "verdict": "confirmed",
                "scanner": "builtin-code",
                "rule_id": "PY-SEED-B",
                "fingerprint": f"fp-b-{suffix}",
                "location": "src/b.py",
            }
            case_b_payload = {
                "case_id": case_b_id,
                "title": "Org B Secret Case",
                "description": "Confidential case for Org B",
                "status": "open",
                "severity": "high",
                "created_at": now,
                "updated_at": now,
                "links": [
                    {
                        "record_type": "scan",
                        "record_id": scan_b_id,
                        "source": "builtin-code",
                    }
                ],
                "notes": [],
            }
            report_b_payload = {
                "report_id": report_b_id,
                "title": "Org B Report",
                "created_at": now,
            }

            for rtype, rid, payload, oid, owner_id in (
                ("scan", scan_a_id, scan_a_payload, org_a_id, user_a_id),
                ("finding", finding_a_id, finding_a_payload, org_a_id, user_a_id),
                ("scan", scan_b_id, scan_b_payload, org_b_id, user_b_id),
                ("finding", finding_b_id, finding_b_payload, org_b_id, user_b_id),
                ("case", case_b_id, case_b_payload, org_b_id, user_b_id),
                ("report", report_b_id, report_b_payload, org_b_id, user_b_id),
            ):
                conn.execute(
                    text(
                        """
                        INSERT INTO public.records (record_type, record_id, payload, owner_user_id)
                        VALUES (:rtype, :rid, CAST(:payload AS json), :owner)
                        """
                    ),
                    {"rtype": rtype, "rid": rid, "payload": json.dumps(payload), "owner": owner_id},
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO public.record_ownership
                            (record_type, record_id, organization_id, engagement_id, created_at,
                             owner_user_id)
                        VALUES (:rtype, :rid, :org_id, NULL, :ts, :owner)
                        """
                    ),
                    {"rtype": rtype, "rid": rid, "org_id": oid, "ts": now, "owner": owner_id},
                )

            # Prove through the admin connection that Organization B's data exists.
            assert (
                conn.execute(
                    text("SELECT count(*) FROM public.organizations WHERE id = :id"),
                    {"id": org_b_id},
                ).scalar_one()
                == 1
            )
            assert (
                conn.execute(
                    text("SELECT count(*) FROM public.engagements WHERE id = :id"),
                    {"id": engagement_b_id},
                ).scalar_one()
                == 1
            )
            assert (
                conn.execute(
                    text(
                        """
                        SELECT count(*)
                          FROM public.record_ownership
                         WHERE organization_id = :org_id
                           AND record_id IN (:scan_id, :finding_id, :case_id, :report_id)
                        """
                    ),
                    {
                        "org_id": org_b_id,
                        "scan_id": scan_b_id,
                        "finding_id": finding_b_id,
                        "case_id": case_b_id,
                        "report_id": report_b_id,
                    },
                ).scalar_one()
                == 4
            )

        # Upgrade only the disposable acceptance database after its single
        # superuser fixture is present; this exercises revisions 0019 through 0021.
        command.upgrade(SQLiteRepository._alembic_config(admin_url), "0021_user_plans_and_usage")
        yield TwoOrgFixture(
            org_a_id=org_a_id,
            user_a_id=user_a_id,
            email_a=email_a,
            password_a=_PASSWORD_A,
            client_a_id=client_a_id,
            engagement_a_id=engagement_a_id,
            scan_a_id=scan_a_id,
            finding_a_id=finding_a_id,
            org_b_id=org_b_id,
            user_b_id=user_b_id,
            email_b=email_b,
            password_b=_PASSWORD_B,
            viewer_b_id=viewer_b_id,
            email_viewer_b=email_viewer_b,
            password_viewer_b=_PASSWORD_VIEWER,
            viewer_org_id=viewer_org_id,
            inactive_b_id=inactive_b_id,
            email_inactive_b=email_inactive_b,
            password_inactive_b=_PASSWORD_INACTIVE,
            no_workspace_user_id=no_workspace_user_id,
            no_workspace_email=no_workspace_email,
            no_workspace_password=_PASSWORD_NO_WORKSPACE,
            client_b_id=client_b_id,
            engagement_b_id=engagement_b_id,
            scan_b_id=scan_b_id,
            finding_b_id=finding_b_id,
            case_b_id=case_b_id,
            report_b_id=report_b_id,
        )
    finally:
        with admin_engine.begin() as conn:
            conn.execute(
                text(
                    """
                    DELETE FROM public.records
                     WHERE record_id IN (
                         SELECT record_id
                           FROM public.record_ownership
                          WHERE organization_id IN (:org_a, :org_b)
                            AND (
                                record_id IN (:sa, :fa, :sb, :fb, :cb, :rb)
                                OR record_type IN ('project', 'upload_session', 'code_job',
                                                   'log_job', 'scan', 'finding', 'case', 'report')
                            )
                     )
                    """
                ),
                {
                    "org_a": org_a_id,
                    "org_b": org_b_id,
                    "sa": scan_a_id,
                    "fa": finding_a_id,
                    "sb": scan_b_id,
                    "fb": finding_b_id,
                    "cb": case_b_id,
                    "rb": report_b_id,
                },
            )
            conn.execute(
                text(
                    """
                    DELETE FROM public.record_ownership
                     WHERE organization_id = :org_b
                        OR record_id IN (:sa, :fa)
                    """
                ),
                {"org_b": org_b_id, "sa": scan_a_id, "fa": finding_a_id},
            )
            conn.execute(
                text("DELETE FROM public.engagements WHERE id IN (:ea, :eb)"),
                {"ea": engagement_a_id, "eb": engagement_b_id},
            )
            conn.execute(
                text("DELETE FROM public.clients WHERE id IN (:ca, :cb)"),
                {"ca": client_a_id, "cb": client_b_id},
            )
            conn.execute(
                text("DELETE FROM public.organization_memberships WHERE organization_id = :oid"),
                {"oid": viewer_org_id},
            )
            conn.execute(
                text("DELETE FROM public.organizations WHERE id = :oid"),
                {"oid": viewer_org_id},
            )
            conn.execute(
                text(
                    "DELETE FROM public.user_sessions WHERE user_id IN (:ua, :ub, :uv, :ui, :unw)"
                ),
                {
                    "ua": user_a_id,
                    "ub": user_b_id,
                    "uv": viewer_b_id,
                    "ui": inactive_b_id,
                    "unw": no_workspace_user_id,
                },
            )
            conn.execute(
                text("DELETE FROM public.user_credentials WHERE user_id = :uid"),
                {"uid": no_workspace_user_id},
            )
            conn.execute(
                text("DELETE FROM public.users WHERE id = :uid"),
                {"uid": no_workspace_user_id},
            )
            if created_superuser:
                conn.execute(
                    text("UPDATE public.users SET status = 'inactive' WHERE id = :ua"),
                    {"ua": user_a_id},
                )
            elif previous_status_a is not None:
                conn.execute(
                    text("UPDATE public.users SET status = :st WHERE id = :ua"),
                    {"st": previous_status_a, "ua": user_a_id},
                )
                conn.execute(
                    text(
                        """
                        UPDATE public.user_credentials
                           SET password_hash = :pw
                         WHERE user_id = :ua
                        """
                    ),
                    {"pw": previous_hash_a, "ua": user_a_id},
                )
        admin_engine.dispose()


def _build_postgres_app(
    tmp_path: Path,
    backend_url: str,
    *,
    log_sources_path: Path | None = None,
    allowed_roots: list[str] | None = None,
) -> Any:
    settings = Settings(
        _env_file=None,
        database_url=backend_url,
        allowed_roots=allowed_roots or [],
        auth_rate_limit=200,
        read_rate_limit=1000,
        job_start_rate_limit=200,
        export_rate_limit=200,
    )
    app = create_app(
        tmp_path / "storage" / "unused.sqlite3",
        tmp_path / "private" / "operator.json",
        log_sources_path=log_sources_path,
        settings=settings,
        serve_frontend=False,
        test_only_project_operation_rate_limit=200,
    )
    assert isinstance(app.state.repository, PostgresRepository)
    assert app.state.repository.database_role == "chinescan_backend"
    assert not app.state.repository.database_role_bypasses_rls
    assert not app.state.repository.database_role_owns_application_tables
    return app


def _login_client(client: TestClient, email: str, password: str) -> str:
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
        headers={"Origin": "http://127.0.0.1"},
    )
    assert response.status_code == 200, response.text
    assert response.cookies.get("chinescan_session")
    return str(response.json()["csrf_token"])


def _assert_scan_page_belongs_to_user(
    response: Any,
    *,
    admin_url: str,
    user_id: str,
    forbidden_scan_ids: set[str],
) -> None:
    assert response.status_code == 200
    items = response.json()["items"]
    scan_ids = {item["scan_id"] for item in items}
    assert scan_ids.isdisjoint(forbidden_scan_ids)
    admin_engine = create_engine(postgresql_driver_url(admin_url), pool_pre_ping=True)
    try:
        with admin_engine.connect() as connection:
            for scan_id in scan_ids:
                owner = connection.execute(
                    text(
                        "SELECT owner_user_id FROM public.records "
                        "WHERE record_type = 'scan' AND record_id = :scan_id"
                    ),
                    {"scan_id": scan_id},
                ).scalar_one_or_none()
                assert owner == user_id
    finally:
        admin_engine.dispose()


def test_postgres_user_without_workspace_cannot_list_scans(tmp_path: Path) -> None:
    backend_url, admin_url = _require_postgres_urls()
    with _seeded_two_orgs(admin_url) as fx:
        app = _build_postgres_app(tmp_path, backend_url)
        with TestClient(
            app, base_url="http://127.0.0.1", client=("127.0.0.1", 51014)
        ) as no_workspace:
            _login_client(no_workspace, fx.no_workspace_email, fx.no_workspace_password)
            assert no_workspace.get("/api/scans").status_code in {403, 404}


def test_postgres_partner_routes_are_isolated_from_owner_and_block_admin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A partner may use analysis routes but cannot read owner data or admin routes."""
    backend_url, admin_url = _require_postgres_urls()
    with _seeded_two_orgs(admin_url) as fx:
        admin_engine = create_engine(postgresql_driver_url(admin_url), pool_pre_ping=True)
        expanded_role_check = False
        try:
            with admin_engine.begin() as connection:
                connection.execute(
                    text("ALTER TABLE public.users DROP CONSTRAINT ck_users_platform_role")
                )
                connection.execute(
                    text(
                        "ALTER TABLE public.users ADD CONSTRAINT ck_users_platform_role "
                        "CHECK (platform_role IN ('user', 'partner', 'superuser'))"
                    )
                )
                expanded_role_check = True
                connection.execute(
                    text("UPDATE public.users SET platform_role = 'partner' WHERE id = :user_id"),
                    {"user_id": fx.user_b_id},
                )

            app = _build_postgres_app(tmp_path, backend_url)
            from chinescan.web.website_auditor_api import WebsiteAuditService

            monkeypatch.setattr(
                WebsiteAuditService,
                "audit",
                lambda _self, _target, _grant: SimpleNamespace(
                    summary=lambda: {"target": "example.test", "status": "complete"}
                ),
            )
            with TestClient(
                app, base_url="http://127.0.0.1", client=("127.0.0.1", 51061)
            ) as partner:
                csrf = _login_client(partner, fx.email_b, fx.password_b)
                partner_session_token = partner.cookies.get("chinescan_session")
                headers = {"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf}
                _assert_scan_page_belongs_to_user(
                    partner.get("/api/scans"),
                    admin_url=admin_url,
                    user_id=fx.user_b_id,
                    forbidden_scan_ids={fx.scan_a_id},
                )
                assert partner.get(f"/api/scans/{fx.scan_a_id}").status_code == 404
                assert partner.get("/api/nmap/profiles").status_code == 200
                assert partner.get("/api/fs/roots").status_code == 403
                assert partner.get("/api/diagnostics").status_code == 403
                assert partner.get("/api/integrations/artex/status").status_code == 403
                assert partner.get("/api/github/status").status_code == 403
                assert partner.get("/api/auth/users").status_code == 403
                assert partner.get("/api/organizations").status_code == 403
                assert (
                    partner.post(
                        "/api/projects/approve-folder", json={}, headers=headers
                    ).status_code
                    == 403
                )
                assert partner.get("/api/code/projects").status_code == 200
                own_export = partner.get(f"/api/reports/{fx.scan_b_id}/json")
                assert own_export.status_code == 200, own_export.text
                assert partner.get(f"/api/reports/{fx.scan_a_id}/json").status_code == 404
                assert (
                    partner.delete(f"/api/scans/{fx.scan_a_id}", headers=headers).status_code == 404
                )
                own_delete_id = f"partner-delete-{uuid4().hex}"
                with app.state.repository.worker_identity_context(fx.user_b_id, fx.org_b_id):
                    app.state.repository.save(
                        "scan",
                        own_delete_id,
                        {
                            "scan_id": own_delete_id,
                            "target_id": "synthetic-target",
                            "scanner": "integration-test",
                            "started_at": datetime.now(UTC).isoformat(),
                            "status": "complete",
                            "finding_ids": [],
                        },
                    )
                own_delete = partner.delete(f"/api/scans/{own_delete_id}", headers=headers)
                assert own_delete.status_code == 204, own_delete.text
                assert partner.get(f"/api/scans/{own_delete_id}").status_code == 404
                website = partner.post(
                    "/api/website-auditor/scans",
                    json={
                        "target": "example.test",
                        "operator": "CI partner",
                        "assert_ownership": True,
                    },
                    headers=headers,
                )
                assert website.status_code == 201, website.text
                escalation = partner.patch(
                    f"/api/auth/users/{fx.user_b_id}/role",
                    json={"platform_role": "superuser"},
                    headers={**headers, "X-Platform-Role": "superuser"},
                )
                assert escalation.status_code == 403
                assert (
                    partner.get(
                        "/api/auth/me", headers={**headers, "X-Platform-Role": "superuser"}
                    ).json()["platform_role"]
                    == "partner"
                )

            with TestClient(
                app, base_url="http://127.0.0.1", client=("127.0.0.1", 51062)
            ) as public_user:
                user_csrf = _login_client(public_user, fx.email_viewer_b, fx.password_viewer_b)
                user_headers = {
                    "Origin": "http://127.0.0.1",
                    "X-CSRF-Token": user_csrf,
                    "X-Platform-Role": "superuser",
                    "X-Chinescan-Organization-ID": fx.viewer_org_id,
                }
                assert (
                    public_user.get("/api/code/projects", headers=user_headers).status_code == 200
                )
                for path, method in (
                    ("/api/log/jobs", "GET"),
                    ("/api/malware/capability", "GET"),
                    ("/api/chain/jobs", "GET"),
                    ("/api/nmap/profiles", "GET"),
                    ("/api/nuclei/scans", "GET"),
                    ("/api/ssl-analyzer/scans", "POST"),
                    ("/api/website-auditor/scans", "POST"),
                    ("/api/github/previews", "POST"),
                ):
                    response = public_user.request(
                        method, path, json={} if method == "POST" else None, headers=user_headers
                    )
                    expected_status = (
                        403
                        if path
                        in {
                            "/api/nmap/profiles",
                            "/api/nuclei/scans",
                            "/api/github/previews",
                        }
                        else 402
                    )
                    assert response.status_code == expected_status, (
                        method,
                        path,
                        response.status_code,
                        response.text,
                    )

            with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51063)) as owner:
                owner_csrf = _login_client(owner, fx.email_a, fx.password_a)
                demoted = owner.patch(
                    f"/api/auth/users/{fx.user_b_id}/role",
                    json={"platform_role": "user"},
                    headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": owner_csrf},
                )
                assert demoted.status_code == 200, demoted.text
                with TestClient(
                    app, base_url="http://127.0.0.1", client=("127.0.0.1", 51064)
                ) as demoted_partner:
                    demoted_partner.cookies.set("chinescan_session", partner_session_token)
                    assert demoted_partner.get("/api/auth/me").status_code == 401
            app.state.repository.close()
        finally:
            if expanded_role_check:
                with admin_engine.begin() as connection:
                    connection.execute(
                        text("UPDATE public.users SET platform_role = 'user' WHERE id = :user_id"),
                        {"user_id": fx.user_b_id},
                    )
                    connection.execute(
                        text("ALTER TABLE public.users DROP CONSTRAINT ck_users_platform_role")
                    )
                    connection.execute(
                        text(
                            "ALTER TABLE public.users ADD CONSTRAINT ck_users_platform_role "
                            "CHECK (platform_role IN ('user', 'superuser'))"
                        )
                    )
            admin_engine.dispose()


def test_postgres_http_main_flow_upload_assessment_log_and_cross_org_isolation(
    tmp_path: Path,
) -> None:
    backend_url, admin_url = _require_postgres_urls()
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True)
    (log_dir / "auth.jsonl").write_text(
        json.dumps(
            {
                "timestamp": "2026-11-30T12:00:00Z",
                "event_type": "auth_failure",
                "source": "sshd",
                "message": "Failed password for invalid user admin",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    log_sources_toml = tmp_path / "log-sources.toml"
    log_sources_toml.write_text(
        f'[[sources]]\nid = "ci-logs"\nname = "CI Logs"\nroot = {json.dumps(str(log_dir))}\n',
        encoding="utf-8",
    )

    with _seeded_two_orgs(admin_url) as fx:
        app = _build_postgres_app(
            tmp_path,
            backend_url,
            log_sources_path=log_sources_toml,
            allowed_roots=[str(log_dir)],
        )
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51001)) as client_a,
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51002)) as client_b,
            TestClient(
                app, base_url="http://127.0.0.1", client=("127.0.0.1", 51003)
            ) as client_viewer,
            TestClient(
                app, base_url="http://127.0.0.1", client=("127.0.0.1", 51004)
            ) as client_inactive,
        ):
            csrf_a = _login_client(client_a, fx.email_a, fx.password_a)
            csrf_b = _login_client(client_b, fx.email_b, fx.password_b)
            csrf_viewer = _login_client(client_viewer, fx.email_viewer_b, fx.password_viewer_b)
            csrf_inactive = _login_client(
                client_inactive, fx.email_inactive_b, fx.password_inactive_b
            )
            headers_a = {"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_a}
            headers_b = {"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_b}
            headers_viewer = {"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_viewer}
            headers_inactive = {"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_inactive}

            # User A main-flow reads: overview, projects, organizations, engagements.
            overview = client_a.get("/api/overview")
            assert overview.status_code == 200, overview.text
            assert overview.json()["scan_count"] >= 1
            assert overview.json()["finding_count"] >= 1
            assert all(item["scan_id"] != fx.scan_b_id for item in overview.json()["recent_scans"])

            assert client_a.get("/api/projects").status_code == 200
            orgs_a = client_a.get("/api/organizations")
            assert orgs_a.status_code == 200
            org_ids_a = {item["id"] for item in orgs_a.json()["items"]}
            assert fx.org_a_id in org_ids_a
            assert fx.org_b_id not in org_ids_a

            engs_a = client_a.get(f"/api/organizations/{fx.org_a_id}/engagements")
            assert engs_a.status_code == 200
            assert {item["id"] for item in engs_a.json()["items"]} >= {fx.engagement_a_id}

            # Folder upload through completion -> code assessment to succeeded.
            source_bytes = b"def run(x):\n    return eval(x)\n"
            upload_create = client_a.post(
                "/api/projects/upload-sessions",
                json={
                    "name": f"pg-upload-{uuid4().hex[:8]}",
                    "approved": True,
                    "expected_file_count": 1,
                    "expected_total_bytes": len(source_bytes),
                },
                headers=headers_a,
            )
            assert upload_create.status_code == 201, upload_create.text
            upload_id = upload_create.json()["upload_id"]

            upload_batch = client_a.put(
                f"/api/projects/upload-sessions/{upload_id}/batches/0",
                json={
                    "files": [
                        {
                            "path": "src/app.py",
                            "content_base64": base64.b64encode(source_bytes).decode(),
                        }
                    ]
                },
                headers=headers_a,
            )
            assert upload_batch.status_code == 200, upload_batch.text

            upload_done = client_a.post(
                f"/api/projects/upload-sessions/{upload_id}/complete",
                headers=headers_a,
            )
            assert upload_done.status_code == 201, upload_done.text
            project_id = upload_done.json()["project_id"]

            code_job_resp = client_a.post(
                f"/api/projects/{project_id}/code-jobs",
                headers=headers_a,
            )
            assert code_job_resp.status_code == 202, code_job_resp.text
            code_job_id = code_job_resp.json()["job_id"]

            deadline = time.monotonic() + 20.0
            code_job: dict[str, Any] = {}
            while time.monotonic() < deadline:
                poll = client_a.get(f"/api/code/jobs/{code_job_id}")
                assert poll.status_code == 200
                code_job = poll.json()
                if code_job["status"] in {"succeeded", "failed"}:
                    break
                time.sleep(0.1)
            assert code_job.get("status") == "succeeded", code_job
            assert code_job.get("scan_id")
            assert client_a.get(f"/api/scans/{code_job['scan_id']}").status_code == 200

            # Log analysis to completion.
            log_job_resp = client_a.post(
                "/api/log/jobs",
                json={"source_id": "ci-logs"},
                headers=headers_a,
            )
            assert log_job_resp.status_code == 202, log_job_resp.text
            log_job_id = log_job_resp.json()["job_id"]

            deadline = time.monotonic() + 20.0
            log_job: dict[str, Any] = {}
            while time.monotonic() < deadline:
                poll = client_a.get(f"/api/log/jobs/{log_job_id}")
                assert poll.status_code == 200
                log_job = poll.json()
                if log_job["status"] in {"succeeded", "partial", "failed"}:
                    break
                time.sleep(0.1)
            assert log_job.get("status") == "succeeded", log_job
            log_scan_id = log_job["scan_id"]
            assert client_a.get(f"/api/log/analyses/{log_scan_id}/events").status_code == 200

            # Organization administration is owner-only; analysis results remain
            # readable only from B's separate personal workspace.
            orgs_b = client_b.get("/api/organizations")
            assert orgs_b.status_code == 403
            _assert_scan_page_belongs_to_user(
                client_b.get("/api/scans"),
                admin_url=admin_url,
                user_id=fx.user_b_id,
                forbidden_scan_ids={fx.scan_a_id, code_job["scan_id"], log_scan_id},
            )
            assert client_b.get(f"/api/scans/{code_job['scan_id']}").status_code == 404
            assert client_b.get(f"/api/scans/{log_scan_id}").status_code == 404
            assert client_b.get(f"/api/findings/{fx.finding_a_id}").status_code == 404

            # A cannot read or write B (forged header + direct object IDs).
            forged_b = {"X-ChiNeScan-Organization-Id": fx.org_b_id}
            for path in ("/api/overview", "/api/scans", "/api/cases", "/api/projects"):
                assert client_a.get(path, headers=forged_b).status_code == 404
            assert (
                client_a.post(
                    "/api/cases",
                    json={"scan_id": fx.scan_b_id, "title": "Forged"},
                    headers={**headers_a, **forged_b},
                ).status_code
                == 404
            )
            for path in (
                f"/api/organizations/{fx.org_b_id}",
                f"/api/organizations/{fx.org_b_id}/clients/{fx.client_b_id}",
                f"/api/organizations/{fx.org_b_id}/engagements/{fx.engagement_b_id}",
                f"/api/scans/{fx.scan_b_id}",
                f"/api/cases/{fx.case_b_id}",
                f"/api/findings/{fx.finding_b_id}",
            ):
                assert client_a.get(path).status_code == 404
            assert (
                client_a.patch(
                    f"/api/organizations/{fx.org_b_id}",
                    json={"name": "Hijacked"},
                    headers=headers_a,
                ).status_code
                == 404
            )
            assert (
                client_a.post(
                    f"/api/organizations/{fx.org_b_id}/engagements",
                    json={"name": "Hijacked"},
                    headers=headers_a,
                ).status_code
                == 404
            )
            assert (
                client_a.post(
                    f"/api/cases/{fx.case_b_id}/notes",
                    json={"body": "Cross-tenant note"},
                    headers=headers_a,
                ).status_code
                == 404
            )

            # B cannot read or write A (forged header + direct object IDs).
            forged_a = {"X-ChiNeScan-Organization-Id": fx.org_a_id}
            assert client_b.get("/api/scans", headers=forged_a).status_code == 404
            assert client_b.get(f"/api/scans/{fx.scan_a_id}").status_code == 404
            assert client_b.get(f"/api/organizations/{fx.org_a_id}").status_code == 403

            # Inactive membership denied.
            assert client_inactive.get("/api/organizations").status_code == 403
            assert client_inactive.get(f"/api/organizations/{fx.org_b_id}").status_code == 403
            assert client_inactive.get("/api/scans", headers=forged_b).status_code == 404
            assert (
                client_inactive.post(
                    "/api/cases",
                    json={"scan_id": fx.scan_b_id, "title": "Inactive"},
                    headers={**headers_inactive, **forged_b},
                ).status_code
                == 404
            )

            # A different non-owner account cannot read or write owner data,
            # regardless of its former viewer membership or a forged org header.
            assert client_viewer.get(f"/api/organizations/{fx.org_a_id}").status_code == 403
            assert client_viewer.get("/api/scans", headers=forged_a).status_code == 404
            assert (
                client_viewer.post(
                    "/api/cases",
                    json={"scan_id": fx.scan_a_id, "title": "Non-owner write"},
                    headers={**headers_viewer, **forged_a},
                ).status_code
                == 404
            )

            # Logout: bad CSRF rejected; valid CSRF revokes server-side and old cookie fails.
            bad_logout = client_b.post(
                "/api/auth/logout",
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": "wrong-csrf-token"},
            )
            assert bad_logout.status_code == 403
            assert client_b.get("/api/auth/session").json()["authenticated"] is True

            old_cookie = client_b.cookies.get("chinescan_session")
            assert old_cookie
            good_logout = client_b.post("/api/auth/logout", headers=headers_b)
            assert good_logout.status_code == 200

            admin_engine = create_engine(postgresql_driver_url(admin_url), pool_pre_ping=True)
            try:
                with admin_engine.connect() as conn:
                    revoked = conn.execute(
                        text(
                            """
                            SELECT count(*)
                              FROM public.user_sessions
                             WHERE user_id = :uid AND revoked_at IS NOT NULL
                            """
                        ),
                        {"uid": fx.user_b_id},
                    ).scalar_one()
                    assert int(revoked) >= 1
            finally:
                admin_engine.dispose()

            assert client_b.get("/api/auth/session").json()["authenticated"] is False

            # Replay old cookie directly.
            client_b.cookies.set("chinescan_session", old_cookie)
            assert client_b.get("/api/auth/session").json()["authenticated"] is False
            assert client_b.get("/api/scans").status_code == 401
            assert client_b.get("/api/organizations").status_code == 401


def test_postgres_concurrent_and_interleaved_requests_never_leak_identity(tmp_path: Path) -> None:
    backend_url, admin_url = _require_postgres_urls()
    with _seeded_two_orgs(admin_url) as fx:
        app = _build_postgres_app(tmp_path, backend_url)
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51011)) as client_a,
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51012)) as client_b,
            TestClient(
                app, base_url="http://127.0.0.1", client=("127.0.0.1", 51013)
            ) as client_anon,
        ):
            csrf_a = _login_client(client_a, fx.email_a, fx.password_a)
            _login_client(client_b, fx.email_b, fx.password_b)

            # Interleaved sequence including errors (404, 403, 422).
            owner_orgs = client_a.get("/api/organizations")
            assert owner_orgs.status_code == 200
            assert {item["id"] for item in owner_orgs.json()["items"]} == {fx.org_a_id}
            assert client_b.get("/api/organizations").status_code == 403
            _assert_scan_page_belongs_to_user(
                client_b.get("/api/scans"),
                admin_url=admin_url,
                user_id=fx.user_b_id,
                forbidden_scan_ids={fx.scan_a_id},
            )
            assert client_a.get(f"/api/organizations/{fx.org_b_id}").status_code == 404
            assert (
                client_a.post(
                    "/api/cases",
                    json={"scan_id": fx.scan_a_id},
                    headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": "invalid"},
                ).status_code
                == 403
            )
            assert client_anon.get("/api/scans").status_code == 401
            assert client_a.get("/api/overview").status_code == 200

            # Concurrent requests sharing the SQLAlchemy connection pool across users.
            def worker_a(iteration: int) -> None:
                if iteration % 3 == 0:
                    assert client_a.get(f"/api/scans/{fx.scan_b_id}").status_code == 404
                elif iteration % 3 == 1:
                    assert (
                        client_a.post(
                            "/api/cases",
                            json={},
                            headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_a},
                        ).status_code
                        == 422
                    )
                orgs = client_a.get("/api/organizations")
                assert orgs.status_code == 200
                org_ids = {item["id"] for item in orgs.json()["items"]}
                assert fx.org_a_id in org_ids
                assert fx.org_b_id not in org_ids
                scans = client_a.get("/api/scans")
                assert scans.status_code == 200
                assert all(item["scan_id"] != fx.scan_b_id for item in scans.json()["items"])

            def worker_b(iteration: int) -> None:
                if iteration % 2 == 0:
                    assert client_b.get(f"/api/scans/{fx.scan_a_id}").status_code == 404
                orgs = client_b.get("/api/organizations")
                assert orgs.status_code == 403
                _assert_scan_page_belongs_to_user(
                    client_b.get("/api/scans"),
                    admin_url=admin_url,
                    user_id=fx.user_b_id,
                    forbidden_scan_ids={fx.scan_a_id},
                )

            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = [
                    pool.submit(worker_a if idx % 2 == 0 else worker_b, idx) for idx in range(18)
                ]
                for future in futures:
                    future.result()

            with app.state.repository.engine.connect() as conn:
                assert (
                    conn.execute(
                        text("SELECT current_setting('chinescan.user_id', true)")
                    ).scalar_one()
                    == ""
                )


def test_postgres_startup_cleanup_operates_under_rls(tmp_path: Path) -> None:
    backend_url, admin_url = _require_postgres_urls()
    with _seeded_two_orgs(admin_url) as fx:
        storage_root = tmp_path / "storage"
        stale_upload_id = str(uuid4())
        staging_dir = storage_root / "uploads" / ".staging" / stale_upload_id
        staging_dir.mkdir(parents=True)
        (staging_dir / "temp.txt").write_text("stale", encoding="utf-8")
        stale_mtime = (
            datetime.now(UTC).timestamp() - SESSION_TTL_SECONDS - STAGING_SWEEP_MARGIN_SECONDS - 60
        )
        os.utime(staging_dir, (stale_mtime, stale_mtime))

        expired_project_dir = storage_root / "uploads" / "expired-proj-1"
        expired_project_dir.mkdir(parents=True)
        (expired_project_dir / "app.py").write_text("print(1)\n", encoding="utf-8")

        past = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
        now = datetime.now(UTC).isoformat()

        admin_engine = create_engine(postgresql_driver_url(admin_url), pool_pre_ping=True)
        stale_records = [
            (
                "code_job",
                "stale-code-job-1",
                {
                    "job_id": "stale-code-job-1",
                    "project_id": "expired-proj-1",
                    "project_name": "Expired",
                    "status": "running",
                    "created_at": past,
                    "started_at": past,
                    "finished_at": None,
                    "scan_id": None,
                    "error": None,
                },
            ),
            (
                "log_job",
                "stale-log-job-1",
                {
                    "job_id": "stale-log-job-1",
                    "source_id": "ci-logs",
                    "source_name": "CI Logs",
                    "status": "queued",
                    "created_at": past,
                    "started_at": None,
                    "finished_at": None,
                    "scan_id": None,
                    "event_count": 0,
                    "alert_count": 0,
                    "error_count": 0,
                    "error": None,
                },
            ),
            (
                "upload_session",
                stale_upload_id,
                {
                    "upload_id": stale_upload_id,
                    "name": "Stale Upload",
                    "expected_file_count": 1,
                    "expected_total_bytes": 5,
                    "received_file_count": 0,
                    "received_total_bytes": 0,
                    "batches": [],
                    "status": "open",
                    "staging_directory": str(staging_dir),
                    "created_at": past,
                    "expires_at": past,
                },
            ),
            (
                "project",
                "expired-proj-1",
                {
                    "project_id": "expired-proj-1",
                    "name": "Expired Upload Project",
                    "kind": "upload",
                    "root": str(expired_project_dir),
                    "configured_by": "dashboard",
                    "created_at": past,
                    "source_expires_at": past,
                    "source_status": "available",
                    "last_scan_refs": [],
                },
            ),
        ]
        try:
            with admin_engine.begin() as conn:
                for rtype, rid, payload in stale_records:
                    conn.execute(
                        text(
                            """
                            INSERT INTO public.records
                                (record_type, record_id, payload, owner_user_id)
                            VALUES (:rtype, :rid, CAST(:payload AS json), :owner)
                            """
                        ),
                        {
                            "rtype": rtype,
                            "rid": rid,
                            "payload": json.dumps(payload),
                            "owner": fx.user_a_id,
                        },
                    )
                    conn.execute(
                        text(
                            """
                            INSERT INTO public.record_ownership
                                (record_type, record_id, organization_id, engagement_id, created_at,
                                 owner_user_id)
                            VALUES (:rtype, :rid, :org_id, NULL, :ts, :owner)
                            """
                        ),
                        {
                            "rtype": rtype,
                            "rid": rid,
                            "org_id": fx.org_a_id,
                            "ts": now,
                            "owner": fx.user_a_id,
                        },
                    )
        finally:
            admin_engine.dispose()

        app = _build_postgres_app(tmp_path, backend_url)
        with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51021)) as client_a:
            _login_client(client_a, fx.email_a, fx.password_a)
            code_job = client_a.get("/api/code/jobs/stale-code-job-1")
            assert code_job.status_code == 200
            assert code_job.json()["status"] == "interrupted"

            log_job = client_a.get("/api/log/jobs/stale-log-job-1")
            assert log_job.status_code == 200
            assert log_job.json()["status"] == "interrupted"

            project = client_a.get("/api/projects/expired-proj-1")
            assert project.status_code == 200
            assert project.json()["source_status"] == "expired"

            assert not staging_dir.exists()
            # Startup's filesystem-only sweep is limited to manager staging directories.
            assert expired_project_dir.is_dir()


def test_postgres_member_management_works_under_rls(tmp_path: Path) -> None:
    backend_url, admin_url = _require_postgres_urls()
    with _seeded_two_orgs(admin_url) as fx:
        app = _build_postgres_app(tmp_path, backend_url)
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51031)) as owner,
            TestClient(
                app, base_url="http://127.0.0.1", client=("127.0.0.1", 51032)
            ) as second_user,
        ):
            _login_client(owner, fx.email_a, fx.password_a)
            csrf_b = _login_client(second_user, fx.email_b, fx.password_b)
            headers_b = {"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_b}

            owned_scans = owner.get("/api/scans")
            assert owned_scans.status_code == 200
            assert fx.scan_a_id in {item["scan_id"] for item in owned_scans.json()["items"]}

            assert second_user.get("/api/organizations").status_code == 403
            _assert_scan_page_belongs_to_user(
                second_user.get("/api/scans"),
                admin_url=admin_url,
                user_id=fx.user_b_id,
                forbidden_scan_ids={fx.scan_a_id},
            )
            assert second_user.get(f"/api/scans/{fx.scan_a_id}").status_code == 404
            assert (
                second_user.post(
                    f"/api/organizations/{fx.org_a_id}/members",
                    json={"user_id": fx.user_a_id, "role": "member"},
                    headers=headers_b,
                ).status_code
                == 403
            )


def test_postgres_only_owner_can_create_organization_under_rls(tmp_path: Path) -> None:
    backend_url, admin_url = _require_postgres_urls()
    with _seeded_two_orgs(admin_url) as fx:
        app = _build_postgres_app(tmp_path, backend_url)
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51041)) as client_b,
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51042)) as owner,
        ):
            csrf_b = _login_client(client_b, fx.email_b, fx.password_b)
            denied = client_b.post(
                "/api/organizations",
                json={"name": "Second Org", "slug": f"second-org-{uuid4().hex[:8]}"},
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_b},
            )
            assert denied.status_code == 403
            csrf_owner = _login_client(owner, fx.email_a, fx.password_a)
            created = owner.post(
                "/api/organizations",
                json={"name": "Second Org", "slug": f"second-org-{uuid4().hex[:8]}"},
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_owner},
            )
            assert created.status_code == 201


@pytest.mark.xfail(
    strict=True,
    reason=(
        "PostgreSQL RLS on organization_invitations and organization_memberships "
        "(chinescan_is_org_member) blocks unauthenticated/non-member token lookup "
        "and initial membership insertion without a SECURITY DEFINER function."
    ),
)
def test_postgres_accept_invitation_requires_sql_support(tmp_path: Path) -> None:
    backend_url, admin_url = _require_postgres_urls()
    with _seeded_two_orgs(admin_url) as fx:
        app = _build_postgres_app(tmp_path, backend_url)
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51051)) as client_b,
            TestClient(
                app, base_url="http://127.0.0.1", client=("127.0.0.1", 51052)
            ) as client_invitee,
        ):
            csrf_b = _login_client(client_b, fx.email_b, fx.password_b)
            invited = client_b.post(
                f"/api/organizations/{fx.org_b_id}/invitations",
                json={"email": f"invitee-{uuid4().hex[:8]}@example.test", "role": "member"},
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_b},
            )
            assert invited.status_code == 201
            token = invited.json()["token"]

            accepted = client_invitee.post(
                "/api/auth/invitations/accept",
                json={"token": token, "password": "Invitee-Valid-Password-2026!x"},
                headers={"Origin": "http://127.0.0.1"},
            )
            assert accepted.status_code == 200


def test_postgres_platform_invitation_acceptance_is_rls_scoped(tmp_path: Path) -> None:
    backend_url, admin_url = _require_postgres_urls()
    with _seeded_two_orgs(admin_url) as fx:
        # The integration database is disposable. Advance its reviewed schema
        # through the same Alembic chain used for deployment.
        command.upgrade(SQLiteRepository._alembic_config(admin_url), "0021_user_plans_and_usage")
        app = _build_postgres_app(tmp_path, backend_url)
        email = f"platform-invite-{uuid4().hex[:10]}@example.test"
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51101)) as owner,
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51102)) as invitee,
        ):
            csrf_owner = _login_client(owner, fx.email_a, fx.password_a)
            created = owner.post(
                "/api/auth/invitations/user",
                json={"email": email, "platform_role": "partner"},
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf_owner},
            )
            assert created.status_code == 201, created.text
            raw_token = (
                created.json().get("invitation_token")
                or created.json()["invitation_url"].split("#", 1)[1]
            )
            accepted = invitee.post(
                "/api/auth/invitations/accept",
                json={
                    "token": raw_token,
                    "email": email,
                    "password": "Postgres invitation strong password 47!",
                },
                headers={"Origin": "http://127.0.0.1"},
            )
            assert accepted.status_code == 200, accepted.text
            assert accepted.json()["role"] == "user"
            user_id = app.state.organization_service.user_id_for_email(email)
            assert user_id is not None
            scan_list = invitee.get("/api/scans")
            _assert_scan_page_belongs_to_user(
                scan_list,
                admin_url=admin_url,
                user_id=user_id,
                forbidden_scan_ids={fx.scan_a_id, fx.scan_b_id},
            )
            assert invitee.get(f"/api/scans/{fx.scan_a_id}").status_code == 404
            owner_items = owner.get("/api/auth/invitations").json()["items"]
            assert any(item["email_normalized"] == email for item in owner_items)
            assert all("token" not in item and "token_hash" not in item for item in owner_items)
            with app.state.repository.identity_context(user_id):
                with app.state.repository.engine.connect() as connection:
                    assert (
                        connection.execute(
                            select(platform_invitations.c.id).where(
                                platform_invitations.c.email_normalized == email
                            )
                        ).first()
                        is None
                    )
        app.state.repository.close()
        # The acceptance database is disposable. Keep the accepted account and its
        # audit trail because PostgreSQL correctly enforces append-only audit rows.


def test_postgres_usage_events_are_isolated_by_authenticated_user(tmp_path: Path) -> None:
    _backend_url, admin_url = _require_postgres_urls()
    with _seeded_two_orgs(admin_url) as fx:
        app = _build_postgres_app(tmp_path, _backend_url)
        try:
            with app.state.repository.identity_context(fx.user_a_id):
                assert (
                    reserve_rate_limit(
                        app.state.repository,
                        fx.user_a_id,
                        "code_assessment",
                        maximum=1,
                        window_seconds=60,
                    )
                    is None
                )
                assert (
                    reserve_rate_limit(
                        app.state.repository,
                        fx.user_a_id,
                        "code_assessment",
                        maximum=1,
                        window_seconds=60,
                    )
                    is not None
                )
            with app.state.repository.identity_context(fx.user_b_id):
                assert (
                    reserve_rate_limit(
                        app.state.repository,
                        fx.user_b_id,
                        "code_assessment",
                        maximum=1,
                        window_seconds=60,
                    )
                    is None
                )
            with app.state.repository.identity_context(fx.user_a_id):
                reserve_usage(
                    app.state.repository,
                    fx.user_a_id,
                    "code_assessment",
                    scan_limit=10,
                )
                assert (
                    usage_summary(app.state.repository, fx.user_a_id)["modules"]["code_assessment"][
                        "used"
                    ]
                    == 1
                )
                assert usage_summary(app.state.repository, fx.user_b_id)["modules"] == {}
                with app.state.repository.engine.begin() as connection:
                    connection.execute(
                        text("UPDATE public.users SET status = 'disabled' WHERE id = :user_id"),
                        {"user_id": fx.user_b_id},
                    )
                with pytest.raises(EntitlementError, match="Account is unavailable"):
                    reserve_usage(
                        app.state.repository,
                        fx.user_b_id,
                        "code_assessment",
                        scan_limit=10,
                    )
                with app.state.repository.engine.begin() as connection:
                    connection.execute(
                        text("UPDATE public.users SET status = 'active' WHERE id = :user_id"),
                        {"user_id": fx.user_b_id},
                    )
        finally:
            app.state.repository.close()


def test_postgres_wallet_watch_rls_isolation(tmp_path: Path) -> None:
    backend_url, admin_url = _require_postgres_urls()
    migration_sql = (
        Path(__file__).resolve().parents[2]
        / "supabase"
        / "migrations"
        / "20261218000000_wallet_watch.sql"
    ).read_text(encoding="utf-8")

    # Schema verification must pass when wallet_watch is absent.
    PostgresRepository._verify_schema(postgresql_driver_url(backend_url))

    admin_engine = create_engine(postgresql_driver_url(admin_url), pool_pre_ping=True)
    raw_conn = admin_engine.raw_connection()
    try:
        with raw_conn.cursor() as cur:
            cur.execute(migration_sql)
        raw_conn.commit()
    finally:
        raw_conn.close()
        admin_engine.dispose()

    # Schema verification and PostgresRepository startup must also pass when wallet_watch exists.
    verified_repo = PostgresRepository(backend_url, storage_root=tmp_path)
    verified_repo.close()

    from chinescan.wallet.service import WalletLookupService
    from chinescan.wallet.watchlist import WalletWatchStore, WatchlistNotFoundError

    with _seeded_two_orgs(admin_url) as fx:
        backend_engine = create_engine(postgresql_driver_url(backend_url), pool_pre_ping=True)
        try:
            store = WalletWatchStore(backend_engine)
            lookup_service = WalletLookupService()
            entry = store.add_entry(
                fx.user_a_id,
                fx.org_a_id,
                "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
                label="User A Wallet",
                lookup_service=lookup_service,
            )
            listed_a = store.list_entries(fx.user_a_id)
            assert [item.id for item in listed_a] == [entry.id]

            # User B cannot see or delete User A's entry under FORCE ROW LEVEL SECURITY.
            assert store.list_entries(fx.user_b_id) == []
            with pytest.raises(WatchlistNotFoundError):
                store.delete_entry(fx.user_b_id, entry.id)

            store.delete_entry(fx.user_a_id, entry.id)
            assert store.list_entries(fx.user_a_id) == []
        finally:
            backend_engine.dispose()
