"""Platform-role route policy and identity isolation tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest
from alembic import command
from alembic.migration import MigrationContext
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, text, update
from sqlalchemy.exc import IntegrityError

from chinescan.core.config.settings import Settings
from chinescan.core.identity import _invitation_expired
from chinescan.core.models.investigation import Scan, ScanVerdict
from chinescan.core.storage.sqlite import (
    SQLiteRepository,
    organization_audit_events,
    organizations,
    platform_invitations,
    users,
)
from chinescan.web.app import COOKIE_NAME, create_app
from chinescan.web.auth import create_operator
from chinescan.web.route_policy import ROUTE_POLICY, route_policy


def _register_user(app, role: str) -> tuple[str, str]:
    user_id = str(uuid4())
    email = f"{role}-{user_id[:8]}@example.test"
    stamp = datetime.now(UTC).isoformat()
    with app.state.repository.engine.begin() as connection:
        connection.execute(
            insert(users).values(
                id=user_id,
                email_normalized=email,
                display_name=role,
                status="active",
                platform_role=role,
                auth_epoch="synthetic-epoch",
                created_at=stamp,
                updated_at=stamp,
            )
        )
    with app.state.repository.identity_context(user_id):
        organization = app.state.organization_service.create_organization(
            user_id, "Personal workspace", f"personal-{user_id.replace('-', '')[:20]}"
        )
    return user_id, organization["id"]


def _upgrade_to_platform_roles(app) -> None:
    config = app.state.repository._alembic_config(
        f"sqlite:///{app.state.repository.path.as_posix()}"
    )
    owner_id = app.state.organization_service.operator_user_id
    assert owner_id is not None
    with app.state.repository.identity_context(owner_id):
        with app.state.repository.engine.begin() as connection:
            connection.execute(text("UPDATE organizations SET name = 'ChiNeScan Administration'"))
    command.upgrade(config, "0019_platform_partner_role")
    app.state.repository._owner_migration_applied = True
    app.state.repository._refresh_owner_tables()


def _login(app, client: TestClient, user_id: str, email: str) -> dict[str, str]:
    with app.state.repository.engine.connect() as connection:
        auth_epoch = connection.execute(
            select(users.c.auth_epoch).where(users.c.id == user_id)
        ).scalar_one()
    token, session = app.state.session_store.create(email, auth_epoch, user_id=user_id)
    client.cookies.set(COOKIE_NAME, token)
    return {"Origin": str(client.base_url).rstrip("/"), "X-CSRF-Token": session.csrf_token}


def test_every_registered_api_route_has_an_explicit_policy(tmp_path: Path) -> None:
    credential = tmp_path / "operator.json"
    create_operator(credential, "owner@example.test", "Synthetic secure passphrase 71!")
    app = create_app(tmp_path / "db.sqlite3", credential, serve_frontend=False)
    _upgrade_to_platform_roles(app)
    try:
        expected_roles = {
            "public": None,
            "owner-only": frozenset({"superuser"}),
            "partner-allowed": frozenset({"superuser", "partner"}),
            "user-allowed": frozenset({"superuser", "partner", "user"}),
        }
        uncovered: list[tuple[str, str]] = []
        conflicting_ties: list[tuple[str, str, str]] = []
        for route in app.routes:
            if not isinstance(route, APIRoute) or not route.path.startswith("/api/"):
                continue
            for method in route.methods or set():
                policy = route_policy(method, route.path)
                if policy is None:
                    uncovered.append((method, route.path))
                else:
                    assert policy.allowed_roles == expected_roles[policy.classification]
                    matches = [
                        candidate
                        for candidate in ROUTE_POLICY
                        if (method in candidate.methods or "*" in candidate.methods)
                        and fnmatchcase(route.path, candidate.path_pattern)
                    ]
                    specificity = max(len(item.path_pattern.replace("*", "")) for item in matches)
                    tied_classes = {
                        item.classification
                        for item in matches
                        if len(item.path_pattern.replace("*", "")) == specificity
                    }
                    if len(tied_classes) > 1:
                        conflicting_ties.append(
                            (method, route.path, ",".join(sorted(tied_classes)))
                        )
        assert uncovered == []
        assert conflicting_ties == []
        policy_keys = [
            (item.methods, item.path_pattern, item.classification, item.allowed_roles)
            for item in ROUTE_POLICY
        ]
        assert len(policy_keys) == len(set(policy_keys))
        assert route_policy("GET", "/api/unclassified") is None
        assert ROUTE_POLICY
        app.add_api_route(
            "/api/unclassified",
            lambda: JSONResponse({"ok": True}),
            methods=["GET"],
        )
        with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000)) as client:
            assert (
                client.get("/api/unclassified", headers={"Origin": "http://127.0.0.1"}).status_code
                == 403
            )
    finally:
        app.state.repository.engine.dispose()


def test_route_policy_role_matrix_and_partner_invites_are_deferred() -> None:
    assert route_policy("GET", "/api/scans").allowed_roles == frozenset(
        {"user", "partner", "superuser"}
    )
    assert route_policy("POST", "/api/nmap/scans").allowed_roles == frozenset(
        {"partner", "superuser"}
    )
    for path in (
        "/api/fs/list",
        "/api/diagnostics",
        "/api/auth/users",
        "/api/organizations/acme/invitations",
        "/api/projects/approve-folder",
    ):
        policy = route_policy("POST" if "invitations" in path or "approve" in path else "GET", path)
        assert policy is not None
        assert policy.classification == "owner-only"
        assert policy.allowed_roles == frozenset({"superuser"})
    assert route_policy("GET", "/api/dashboard/scores").allowed_roles == frozenset(
        {"user", "partner", "superuser"}
    )
    assert route_policy("GET", "/api/dashboard/future-route").allowed_roles == frozenset(
        {"partner", "superuser"}
    )


def test_sqlite_startup_preserves_revision_0019_and_partner_account(tmp_path: Path) -> None:
    credential = tmp_path / "operator.json"
    create_operator(credential, "owner@example.test", "Synthetic secure passphrase 71!")
    path = tmp_path / "db.sqlite3"
    app = create_app(path, credential, serve_frontend=False)
    _upgrade_to_platform_roles(app)
    partner_id, _ = _register_user(app, "partner")
    app.state.repository.close()
    reopened = SQLiteRepository(path)
    try:
        with reopened.engine.connect() as connection:
            revision = MigrationContext.configure(connection).get_current_revision()
            partner_role = connection.execute(
                select(users.c.platform_role).where(users.c.id == partner_id)
            ).scalar_one()
        assert revision == "0019_platform_partner_role"
        assert partner_role == "partner"
    finally:
        reopened.close()


def test_platform_invitation_creates_personal_accounts_and_limits_partner_invites(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    credential = tmp_path / "operator.json"
    create_operator(credential, "owner@example.test", "Synthetic secure passphrase 71!")
    db = tmp_path / "platform-invites.sqlite3"
    app = create_app(
        db,
        credential,
        serve_frontend=False,
        settings=Settings(public_app_url="https://chinescan.net"),
    )
    config = SQLiteRepository._alembic_config(f"sqlite:///{db.as_posix()}")
    _upgrade_to_platform_roles(app)
    command.upgrade(config, "0021_user_plans_and_usage")
    app.state.repository._owner_migration_applied = True
    app.state.repository._refresh_owner_tables()
    app.state.identity_service.refresh_schema_compatibility()
    try:
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51071)) as owner,
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51072)) as partner,
            TestClient(
                app, base_url="http://127.0.0.1", client=("127.0.0.1", 51073)
            ) as invited_user,
        ):
            owner_headers = {"Origin": "http://127.0.0.1"}
            owner_login = owner.post(
                "/api/auth/login",
                json={"email": "owner@example.test", "password": "Synthetic secure passphrase 71!"},
                headers=owner_headers,
            )
            assert owner_login.status_code == 200
            owner_headers["X-CSRF-Token"] = owner_login.json()["csrf_token"]
            rejected_host = owner.post(
                "/api/auth/invitations/partner",
                json={"email": "spoofed-host@example.test"},
                headers={**owner_headers, "Host": "spoofed.example.test"},
            )
            assert rejected_host.status_code == 400
            assert owner.post(
                "/api/auth/signup",
                json={"email": "open@example.test", "password": "Synthetic secure passphrase 71!"},
                headers=owner_headers,
            ).status_code in {400, 422}

            partner_invite = owner.post(
                "/api/auth/invitations/partner",
                json={"email": "partner@example.test", "platform_role": "superuser"},
                headers={**owner_headers, "X-Forwarded-Host": "spoofed.example.test"},
            )
            assert partner_invite.status_code == 201
            assert partner_invite.json()["invitation_url"].startswith(
                "https://chinescan.net/accept-invitation#"
            )
            partner_token = partner_invite.json()["invitation_url"].split("#", 1)[1]
            accepted_partner = partner.post(
                "/api/auth/invitations/accept",
                json={
                    "token": partner_token,
                    "email": "partner@example.test",
                    "password": "Partner strong passphrase 47!",
                },
                headers={"Origin": "http://127.0.0.1"},
            )
            assert accepted_partner.status_code == 200, accepted_partner.text
            partner_headers = {
                "Origin": "http://127.0.0.1",
                "X-CSRF-Token": accepted_partner.json()["csrf_token"],
            }
            assert partner.get("/api/auth/users").status_code == 403

            own_invite = partner.post(
                "/api/auth/invitations/user",
                json={"email": "user@example.test", "platform_role": "superuser"},
                headers=partner_headers,
            )
            assert own_invite.status_code == 201
            assert own_invite.json()["platform_role"] == "user"
            user_token = own_invite.json()["invitation_url"].split("#", 1)[1]
            assert (
                partner.post(
                    "/api/auth/invitations/partner",
                    json={"email": "escalation@example.test"},
                    headers=partner_headers,
                ).status_code
                == 403
            )
            assert (
                partner.post(
                    "/api/auth/invitations/accept",
                    json={
                        "token": user_token,
                        "email": "other@example.test",
                        "password": "User strong passphrase 93!",
                    },
                    headers={"Origin": "http://127.0.0.1"},
                ).status_code
                == 400
            )
            accepted_user = invited_user.post(
                "/api/auth/invitations/accept",
                json={
                    "token": user_token,
                    "email": "user@example.test",
                    "password": "User strong passphrase 93!",
                },
                headers={"Origin": "http://127.0.0.1"},
            )
            assert accepted_user.status_code == 200, accepted_user.text
            assert accepted_user.json()["role"] == "user"
            assert invited_user.get("/api/auth/users").status_code == 403

            listed_by_partner = partner.get("/api/auth/invitations").json()["items"]
            assert [row["email_normalized"] for row in listed_by_partner] == ["user@example.test"]
            assert all("token" not in row and "token_hash" not in row for row in listed_by_partner)
            owner_users = owner.get("/api/auth/users")
            assert owner_users.status_code == 200
            owner_rows = owner_users.json()["items"]
            assert {row["email_normalized"] for row in owner_rows} >= {
                "owner@example.test",
                "partner@example.test",
                "user@example.test",
            }
            assert all(
                not ({"scan", "finding", "file", "payload"} & row.keys()) for row in owner_rows
            )

            with app.state.repository.engine.connect() as connection:
                invitation = connection.execute(
                    select(platform_invitations).where(
                        platform_invitations.c.id == own_invite.json()["id"]
                    )
                ).first()
                assert invitation is not None and invitation.token_hash != user_token
                assert user_token not in repr(invitation._mapping)
                assert invitation.used_at is not None
                workspace = connection.execute(
                    text("SELECT count(*) FROM organizations WHERE slug LIKE 'personal-%'")
                ).scalar_one()
                assert workspace >= 3
            assert partner_token not in caplog.text
            assert user_token not in caplog.text
    finally:
        app.state.repository.close()


def test_platform_invitation_expiry_revocation_and_atomic_single_use(tmp_path: Path) -> None:
    credential = tmp_path / "operator.json"
    create_operator(credential, "owner@example.test", "Synthetic secure passphrase 71!")
    db = tmp_path / "platform-invite-state.sqlite3"
    app = create_app(db, credential, serve_frontend=False)
    config = SQLiteRepository._alembic_config(f"sqlite:///{db.as_posix()}")
    _upgrade_to_platform_roles(app)
    command.upgrade(config, "0021_user_plans_and_usage")
    app.state.repository._owner_migration_applied = True
    app.state.repository._refresh_owner_tables()
    app.state.identity_service.refresh_schema_compatibility()
    try:
        with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51074)) as owner:
            base_headers = {"Origin": "http://127.0.0.1"}
            login = owner.post(
                "/api/auth/login",
                json={"email": "owner@example.test", "password": "Synthetic secure passphrase 71!"},
                headers=base_headers,
            )
            base_headers["X-CSRF-Token"] = login.json()["csrf_token"]
            expired = owner.post(
                "/api/auth/invitations/user",
                json={"email": "expired@example.test"},
                headers=base_headers,
            ).json()
            wrong_token = owner.post(
                "/api/auth/invitations/accept",
                json={
                    "token": "synthetic-wrong-invitation-token-72",
                    "email": "expired@example.test",
                    "password": "Expired strong passphrase 29!",
                },
                headers=base_headers,
            )
            assert wrong_token.status_code == 400
            assert "synthetic-wrong-invitation-token-72" not in wrong_token.text
            with app.state.repository.engine.begin() as connection:
                connection.execute(
                    update(platform_invitations)
                    .where(platform_invitations.c.id == expired["id"])
                    .values(expires_at="2000-01-01T00:00:00+00:00")
                )
            expired_result = owner.post(
                "/api/auth/invitations/accept",
                json={
                    "token": expired.get("invitation_token")
                    or expired["invitation_url"].split("#", 1)[1],
                    "email": "expired@example.test",
                    "password": "Expired strong passphrase 29!",
                },
                headers=base_headers,
            )
            assert expired_result.status_code == 400

            revoked = owner.post(
                "/api/auth/invitations/user",
                json={"email": "revoked@example.test"},
                headers=base_headers,
            ).json()
            revoke = owner.post(
                f"/api/auth/invitations/{revoked['id']}/revoke", headers=base_headers
            )
            assert revoke.status_code == 200
            revoked_result = owner.post(
                "/api/auth/invitations/accept",
                json={
                    "token": revoked.get("invitation_token")
                    or revoked["invitation_url"].split("#", 1)[1],
                    "email": "revoked@example.test",
                    "password": "Revoked strong passphrase 29!",
                },
                headers=base_headers,
            )
            assert revoked_result.status_code == 400

            concurrent = owner.post(
                "/api/auth/invitations/user",
                json={"email": "single-use@example.test"},
                headers=base_headers,
            ).json()
            token = (
                concurrent.get("invitation_token") or concurrent["invitation_url"].split("#", 1)[1]
            )
            barrier = Barrier(2)

            def accept_once(port: int) -> int:
                with TestClient(
                    app, base_url="http://127.0.0.1", client=("127.0.0.1", port)
                ) as client:
                    barrier.wait()
                    return client.post(
                        "/api/auth/invitations/accept",
                        json={
                            "token": token,
                            "email": "single-use@example.test",
                            "password": "Single use strong passphrase 81!",
                        },
                        headers={"Origin": "http://127.0.0.1"},
                    ).status_code

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(accept_once, [51075, 51076]))
            assert sorted(results) == [200, 400]

            for index in range(2):
                allowed = owner.post(
                    "/api/auth/invitations/user",
                    json={"email": f"rate-limit-{index}@example.test"},
                    headers=base_headers,
                )
                assert allowed.status_code == 201
            limited_create = owner.post(
                "/api/auth/invitations/user",
                json={"email": "rate-limit-final@example.test"},
                headers=base_headers,
            )
            assert limited_create.status_code == 429
            limited_accept = owner.post(
                "/api/auth/invitations/accept",
                json={
                    "token": "synthetic-wrong-invitation-token-72",
                    "email": "rate-limit-final@example.test",
                    "password": "Rate limited strong passphrase 19!",
                },
                headers=base_headers,
            )
            assert limited_accept.status_code == 429
    finally:
        app.state.repository.close()


def test_platform_invitation_falls_back_to_path_and_one_time_token(tmp_path: Path) -> None:
    credential = tmp_path / "operator.json"
    create_operator(credential, "owner@example.test", "Synthetic secure passphrase 71!")
    db = tmp_path / "fallback-invites.sqlite3"
    app = create_app(
        db,
        credential,
        serve_frontend=False,
        settings=Settings(public_app_url=None, cors_allowed_origins=[]),
    )
    _upgrade_to_platform_roles(app)
    command.upgrade(
        SQLiteRepository._alembic_config(f"sqlite:///{db.as_posix()}"),
        "0021_user_plans_and_usage",
    )
    app.state.repository._owner_migration_applied = True
    app.state.repository._refresh_owner_tables()
    app.state.identity_service.refresh_schema_compatibility()
    try:
        with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51077)) as owner:
            login = owner.post(
                "/api/auth/login",
                json={"email": "owner@example.test", "password": "Synthetic secure passphrase 71!"},
                headers={"Origin": "http://127.0.0.1"},
            )
            created = owner.post(
                "/api/auth/invitations/user",
                json={"email": "fallback@example.test"},
                headers={
                    "Origin": "http://127.0.0.1",
                    "X-CSRF-Token": login.json()["csrf_token"],
                    "X-Forwarded-Host": "spoofed.example.test",
                },
            )
            assert created.status_code == 201
            payload = created.json()
            assert payload["invitation_path"] == "/accept-invitation"
            assert payload["invitation_token"]
            assert "invitation_url" not in payload
    finally:
        app.state.repository.close()


@pytest.mark.parametrize(
    ("expires_at", "expired"),
    [
        ("2031-04-05T06:07:08.000000+00:00", True),
        ("2031-04-05T06:07:07.000000+00:00", True),
        ("2031-04-05T06:07:09.000000+00:00", False),
    ],
)
def test_invitation_expiry_uses_utc_datetime_boundaries(expires_at: str, expired: bool) -> None:
    assert _invitation_expired(expires_at, "2031-04-05T06:07:08.000000+00:00") is expired


def test_invitation_expiry_normalizes_timezone_offsets() -> None:
    assert _invitation_expired("2031-04-05T07:07:08+01:00", "2031-04-05T06:07:08+00:00")


def test_platform_inviter_must_remain_authorized_and_pending_invites_are_revoked(
    tmp_path: Path,
) -> None:
    credential = tmp_path / "operator.json"
    create_operator(credential, "owner@example.test", "Synthetic secure passphrase 71!")
    app = create_app(tmp_path / "inviter-state.sqlite3", credential, serve_frontend=False)
    _upgrade_to_platform_roles(app)
    command.upgrade(
        SQLiteRepository._alembic_config(
            f"sqlite:///{(tmp_path / 'inviter-state.sqlite3').as_posix()}"
        ),
        "0021_user_plans_and_usage",
    )
    app.state.repository._owner_migration_applied = True
    app.state.repository._refresh_owner_tables()
    app.state.identity_service.refresh_schema_compatibility()
    owner_id = app.state.organization_service.operator_user_id
    assert owner_id is not None
    try:
        with app.state.repository.identity_context(owner_id):
            owner_invitation = app.state.identity_service.create_platform_invitation(
                owner_id, "partner@example.test", "partner"
            )
        assert owner_invitation is not None
        accepted = app.state.identity_service.accept_platform_invitation(
            owner_invitation["token"],
            "partner@example.test",
            "Partner strong passphrase 47!",
        )
        partner_id = accepted["user"]["id"]
        with app.state.repository.identity_context(partner_id):
            pending = app.state.identity_service.create_platform_invitation(
                partner_id, "pending@example.test", "user"
            )
        assert pending is not None
        with app.state.repository.identity_context(owner_id):
            assert app.state.identity_service.set_platform_role(owner_id, partner_id, "user")
        with pytest.raises(ValueError, match="Invitation is invalid or unavailable"):
            app.state.identity_service.accept_platform_invitation(
                pending["token"], "pending@example.test", "Pending strong passphrase 47!"
            )
        with app.state.repository.engine.connect() as connection:
            demotion_revocation = connection.execute(
                select(platform_invitations.c.revoked_at).where(
                    platform_invitations.c.id == pending["id"]
                )
            ).scalar_one()
            audit_actions = (
                connection.execute(select(organization_audit_events.c.action)).scalars().all()
            )
        assert demotion_revocation is not None
        assert "platform.invitation_revoked:inviter_demoted" in audit_actions

        active_partner_id, _ = _register_user(app, "partner")
        with app.state.repository.identity_context(active_partner_id):
            pending_disabled = app.state.identity_service.create_platform_invitation(
                active_partner_id, "disabled-inviter@example.test", "user"
            )
        assert pending_disabled is not None
        with app.state.repository.identity_context(owner_id):
            assert app.state.identity_service.set_account_status(
                owner_id, active_partner_id, "disabled"
            )
        with pytest.raises(ValueError, match="Invitation is invalid or unavailable"):
            app.state.identity_service.accept_platform_invitation(
                pending_disabled["token"],
                "disabled-inviter@example.test",
                "Disabled strong passphrase 47!",
            )
        with app.state.repository.engine.connect() as connection:
            disabled_revocation = connection.execute(
                select(platform_invitations.c.revoked_at).where(
                    platform_invitations.c.id == pending_disabled["id"]
                )
            ).scalar_one()
            audit_actions = (
                connection.execute(select(organization_audit_events.c.action)).scalars().all()
            )
        assert disabled_revocation is not None
        assert "platform.invitation_revoked:inviter_disabled" in audit_actions
    finally:
        app.state.repository.close()


def test_partner_and_user_only_read_their_own_scans_and_cannot_reach_admin(tmp_path: Path) -> None:
    credential = tmp_path / "operator.json"
    create_operator(credential, "owner@example.test", "Synthetic secure passphrase 71!")
    app = create_app(tmp_path / "db.sqlite3", credential, serve_frontend=False)
    _upgrade_to_platform_roles(app)
    owner_id = app.state.organization_service.operator_user_id
    assert owner_id is not None
    owner_org = app.state.organization_service.personal_organization_id(owner_id)
    assert owner_org is not None
    partner_id, partner_org = _register_user(app, "partner")
    user_id, user_org = _register_user(app, "user")
    app.add_api_route(
        "/api/dashboard/partner-only",
        lambda: {"ok": True},
        methods=["GET"],
    )

    scan_ids = {"owner-scan": (owner_id, owner_org), "partner-scan": (partner_id, partner_org)}
    for scan_id, (user_id_for_scan, organization_id) in scan_ids.items():
        with app.state.repository.worker_identity_context(user_id_for_scan, organization_id):
            app.state.repository.save(
                "scan",
                scan_id,
                Scan(
                    scan_id=scan_id,
                    target_id="synthetic-target",
                    scanner="unit",
                    started_at=datetime.now(UTC),
                    status="complete",
                    finding_ids=[],
                    verdict=ScanVerdict.NO_MATCHES_WITH_GAPS,
                ).model_dump(mode="json"),
            )

    partner_client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50001))
    user_client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50002))
    try:
        partner_email = f"partner-{partner_id[:8]}@example.test"
        user_email = f"user-{user_id[:8]}@example.test"
        partner_headers = _login(app, partner_client, partner_id, partner_email)
        user_headers = _login(app, user_client, user_id, user_email)

        for client, headers, own_id in (
            (partner_client, partner_headers, "partner-scan"),
            (user_client, user_headers, None),
        ):
            response = client.get("/api/scans", headers=headers)
            assert response.status_code == 200
            returned = {item.get("scan_id") or item.get("id") for item in response.json()["items"]}
            assert "owner-scan" not in returned
            if own_id is None:
                assert returned == set()
            else:
                assert returned == {own_id}
                assert client.get("/api/scans/owner-scan", headers=headers).status_code == 404

        for client, headers in (
            (partner_client, partner_headers),
            (user_client, user_headers),
        ):
            assert client.get("/api/diagnostics", headers=headers).status_code == 403
            # The collection handler is reserved for PR C, but its declared
            # owner-only policy still denies partner and user callers now.
            assert client.get("/api/auth/users", headers=headers).status_code == 403
            assert (
                client.post("/api/projects/approve-folder", json={}, headers=headers).status_code
                == 403
            )
            assert (
                client.get(
                    "/api/fs/list",
                    params={"directory_id": "root", "capability": "project_directory"},
                    headers=headers,
                ).status_code
                == 403
            )
        assert partner_client.get("/api/nmap/profiles", headers=partner_headers).status_code == 200
        assert user_client.get("/api/nmap/profiles", headers=user_headers).status_code == 403
        assert (
            partner_client.get("/api/dashboard/scores", headers=partner_headers).status_code == 200
        )
        assert user_client.get("/api/dashboard/scores", headers=user_headers).status_code == 200
        assert (
            partner_client.get("/api/dashboard/partner-only", headers=partner_headers).status_code
            == 200
        )
        assert (
            user_client.get("/api/dashboard/partner-only", headers=user_headers).status_code == 403
        )
        assert (
            partner_client.delete("/api/scans/partner-scan", headers=partner_headers).status_code
            == 204
        )
        assert (
            partner_client.get("/api/scans/partner-scan", headers=partner_headers).status_code
            == 404
        )

        owner_client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50003))
        try:
            owner_headers = _login(app, owner_client, owner_id, "owner@example.test")
            owner_response = owner_client.get("/api/scans", headers=owner_headers)
            assert owner_response.status_code == 200
            owner_items = {
                item.get("scan_id") or item.get("id") for item in owner_response.json()["items"]
            }
            assert owner_items == {"owner-scan"}
        finally:
            owner_client.close()
    finally:
        partner_client.close()
        user_client.close()
        app.state.repository.engine.dispose()


def test_role_change_is_owner_only_audited_and_invalidates_target_session(tmp_path: Path) -> None:
    credential = tmp_path / "operator.json"
    create_operator(credential, "owner@example.test", "Synthetic secure passphrase 71!")
    app = create_app(tmp_path / "db.sqlite3", credential, serve_frontend=False)
    _upgrade_to_platform_roles(app)
    owner_id = app.state.organization_service.operator_user_id
    assert owner_id is not None
    with app.state.repository.engine.begin() as connection:
        connection.execute(
            update(organizations)
            .where(organizations.c.owner_user_id == owner_id)
            .values(slug="chinescan-administration")
        )
    user_id, _ = _register_user(app, "user")
    owner_client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50004))
    user_client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50005))
    try:
        owner_headers = _login(app, owner_client, owner_id, "owner@example.test")
        user_headers = _login(app, user_client, user_id, f"user-{user_id[:8]}@example.test")
        denied = user_client.patch(
            f"/api/auth/users/{user_id}/role",
            json={"platform_role": "partner"},
            headers={**user_headers, "X-Platform-Role": "superuser"},
        )
        assert denied.status_code == 403
        changed = owner_client.patch(
            f"/api/auth/users/{user_id}/role",
            json={"platform_role": "partner"},
            headers=owner_headers,
        )
        assert changed.status_code == 200
        assert changed.json()["platform_role"] == "partner"
        assert user_client.get("/api/auth/me", headers=user_headers).status_code == 401
        with app.state.repository.engine.connect() as connection:
            refreshed_epoch = connection.execute(
                select(users.c.auth_epoch).where(users.c.id == user_id)
            ).scalar_one()
        partner_token, partner_session = app.state.session_store.create(
            f"user-{user_id[:8]}@example.test", refreshed_epoch, user_id=user_id
        )
        user_client.cookies.set(COOKIE_NAME, partner_token)
        partner_headers = {
            "Origin": str(user_client.base_url).rstrip("/"),
            "X-CSRF-Token": partner_session.csrf_token,
        }
        escalation = user_client.patch(
            f"/api/auth/users/{user_id}/role",
            json={"platform_role": "superuser"},
            headers=partner_headers,
        )
        assert escalation.status_code == 403
        with app.state.repository.engine.connect() as connection:
            audit = connection.execute(
                select(organization_audit_events).where(
                    organization_audit_events.c.resource_id == user_id
                )
            ).first()
        assert audit is not None
        assert audit.action == "platform.role_changed:user->partner"
        second_owner_id = str(uuid4())
        stamp = datetime.now(UTC).isoformat()
        with pytest.raises(IntegrityError):
            with app.state.repository.engine.begin() as connection:
                connection.execute(
                    insert(users).values(
                        id=second_owner_id,
                        email_normalized=f"second-{second_owner_id[:8]}@example.test",
                        display_name="second owner",
                        status="active",
                        platform_role="superuser",
                        auth_epoch="synthetic-second-owner-epoch",
                        created_at=stamp,
                        updated_at=stamp,
                    )
                )
        with pytest.raises(RuntimeError, match="partner platform accounts"):
            command.downgrade(
                app.state.repository._alembic_config(
                    f"sqlite:///{app.state.repository.path.as_posix()}"
                ),
                "0018_owner_defaults_removed",
            )
    finally:
        owner_client.close()
        user_client.close()
        app.state.repository.engine.dispose()
