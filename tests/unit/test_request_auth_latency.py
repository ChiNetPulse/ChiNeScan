from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient
from starlette.concurrency import run_in_threadpool
from test_web_api import _fixture, _login

from chinescan.core.dashboard_alerts import DashboardAlerts
from chinescan.core.dashboard_intelligence import DashboardIntelligence
from chinescan.core.request_metrics import (
    RequestMetrics,
    reset_current_request_metrics,
    set_current_request_metrics,
)
from chinescan.core.storage.sqlite import SQLiteRepository
from chinescan.web.request_auth import RequestAuthorizationCache


def test_authorization_cache_expiry_and_invalidation() -> None:
    now = [100.0]
    cache = RequestAuthorizationCache(clock=lambda: now[0])
    session = type("CachedSession", (), {"expires_at": time.time() + 60})()
    key = ("hashed-token", "org-a", "member", "GET", False)

    cache.put(key, session, "org-a", "user-a")
    assert cache.get(key) is not None
    cache.invalidate_user("user-a")
    assert cache.get(key) is None

    cache.put(key, session, "org-a", "user-a")
    now[0] += cache.TTL_SECONDS + 0.1
    assert cache.get(key) is None


def test_overview_snapshot_uses_one_query_without_changing_aggregates(
    repository: SQLiteRepository,
) -> None:
    repository.save(
        "scan",
        "scan-overview",
        {"scan_id": "scan-overview", "started_at": "2026-01-01T00:00:00Z"},
    )
    repository.save(
        "finding",
        "finding-overview",
        {"finding_id": "finding-overview", "severity": "high", "verdict": "likely"},
    )
    metrics = RequestMetrics()
    metrics_token = set_current_request_metrics(metrics)
    try:
        scans, scan_count, finding_count, severity, verdict, findings = (
            repository.overview_snapshot()
        )
    finally:
        reset_current_request_metrics(metrics_token)

    assert metrics.snapshot()["db_round_trips"] == 1
    assert scan_count == finding_count == 1
    assert scans[0]["scan_id"] == "scan-overview"
    assert severity == {"high": 1}
    assert verdict == {"likely": 1}
    assert findings[0]["finding_id"] == "finding-overview"


def test_alert_refresh_with_no_new_alerts_uses_two_queries(
    repository: SQLiteRepository, monkeypatch
) -> None:
    import chinescan.core.dashboard_intelligence as dashboard_intelligence_module

    monkeypatch.setattr(
        dashboard_intelligence_module,
        "run_native_parser_worker",
        lambda *_args, **_kwargs: {"result": []},
    )
    alerts = DashboardAlerts(repository)
    intelligence = DashboardIntelligence(repository, alerts)
    metrics = RequestMetrics()
    metrics_token = set_current_request_metrics(metrics)
    try:
        with repository.engine.connect() as connection:
            visible, fingerprints = alerts.list_alerts_and_fingerprints(connection=connection)
            added = intelligence.refresh_alerts(
                connection=connection,
                existing_fingerprints=fingerprints,
            )
    finally:
        reset_current_request_metrics(metrics_token)

    assert visible == []
    assert added == []
    assert metrics.snapshot()["db_round_trips"] == 2


def test_revoked_session_cannot_be_reloaded_from_session_cache(tmp_path) -> None:
    app, client, _credential, _database = _fixture(tmp_path)
    store = app.state.session_store
    try:
        user_id = str(app.state.local_operator_user_id)
        token, _session = store.create("analyst@example.test", "epoch", user_id=user_id)
        assert store.get(token) is not None
        store.revoke(token)
        assert store.get(token) is None
    finally:
        client.close()
        app.state.repository.close()


def test_concurrent_threadpool_requests_keep_identity_context_isolated(
    repository: SQLiteRepository,
) -> None:
    async def read_as(user_id: str, organization_id: str) -> tuple[str | None, str | None, bool]:
        with repository.authorized_request_context(organization_id, user_id, write=True):
            return await run_in_threadpool(
                lambda: (
                    repository._current_organization_id(),
                    repository._organization_principal_id.get(),
                    repository._organization_write_access.get(),
                )
            )

    async def concurrent_requests():
        return await asyncio.gather(
            read_as("user-a", "org-a"),
            read_as("user-b", "org-b"),
        )

    baseline = (
        repository._current_organization_id(),
        repository._organization_principal_id.get(),
        repository._organization_write_access.get(),
    )
    first, second = asyncio.run(concurrent_requests())
    assert first == ("org-a", "user-a", True)
    assert second == ("org-b", "user-b", True)
    assert (
        repository._current_organization_id(),
        repository._organization_principal_id.get(),
        repository._organization_write_access.get(),
    ) == baseline


def _login_headers(client: TestClient, *, email: str = "analyst@example.test") -> dict[str, str]:
    response = _login(client, email=email)
    assert response.status_code == 200, response.text
    return {
        "Origin": str(client.base_url).rstrip("/"),
        "X-CSRF-Token": response.json()["csrf_token"],
    }


def _invite_member(
    app: Any,
    owner: TestClient,
    owner_headers: dict[str, str],
    organization_id: str,
    email: str,
    *,
    role: str = "admin",
) -> tuple[TestClient, str, str]:
    invitation = owner.post(
        f"/api/organizations/{organization_id}/invitations",
        json={"email": email, "role": role},
        headers=owner_headers,
    )
    assert invitation.status_code == 201, invitation.text
    member = TestClient(
        app,
        base_url=str(owner.base_url),
        client=("127.0.0.1", 50117 + len(email)),
    )
    accepted = member.post(
        "/api/auth/invitations/accept",
        json={"token": invitation.json()["token"], "password": "Member-passphrase-2026!"},
        headers={"Origin": str(member.base_url).rstrip("/")},
    )
    assert accepted.status_code == 200, accepted.text
    return (
        member,
        str(app.state.organization_service.user_id_for_email(email)),
        accepted.json()["csrf_token"],
    )


def _organization_id(app: Any) -> str:
    operator_id = app.state.local_operator_user_id
    assert operator_id
    organization_id = app.state.organization_service.personal_organization_id(operator_id)
    assert organization_id
    return organization_id


def test_member_removal_and_role_downgrade_invalidate_warm_authorization(tmp_path) -> None:
    app, owner, _credentials, _database = _fixture(tmp_path)
    owner_headers = _login_headers(owner)
    organization_id = _organization_id(app)
    member, user_id, csrf = _invite_member(
        app, owner, owner_headers, organization_id, "member@example.test"
    )
    member_headers = {"X-Chinescan-Organization-Id": organization_id}
    write_headers = {
        **member_headers,
        "Origin": str(member.base_url).rstrip("/"),
        "X-CSRF-Token": csrf,
    }
    try:
        assert member.get("/api/scans", headers=member_headers).status_code == 200
        revoked = owner.patch(
            f"/api/organizations/{organization_id}/members/{user_id}",
            json={"status": "revoked"},
            headers=owner_headers,
        )
        assert revoked.status_code == 200, revoked.text
        assert member.get("/api/scans", headers=member_headers).status_code == 404

        restored = owner.patch(
            f"/api/organizations/{organization_id}/members/{user_id}",
            json={"status": "active"},
            headers=owner_headers,
        )
        assert restored.status_code == 200, restored.text
        assert member.post("/api/cases", json={}, headers=write_headers).status_code == 422
        downgraded = owner.patch(
            f"/api/organizations/{organization_id}/members/{user_id}",
            json={"role": "viewer"},
            headers=owner_headers,
        )
        assert downgraded.status_code == 200, downgraded.text
        own_scans = member.get("/api/scans", headers=member_headers)
        assert own_scans.status_code == 200
    finally:
        member.close()
        owner.close()
        app.state.repository.close()


def test_deactivated_user_is_denied_after_cached_request(tmp_path) -> None:
    app, owner, _credentials, _database = _fixture(tmp_path)
    owner_headers = _login_headers(owner)
    organization_id = _organization_id(app)
    member, user_id, _csrf = _invite_member(
        app, owner, owner_headers, organization_id, "disabled@example.test"
    )
    member_headers = {"X-Chinescan-Organization-Id": organization_id}
    try:
        assert member.get("/api/scans", headers=member_headers).status_code == 200
        disabled = owner.patch(
            f"/api/auth/users/{user_id}/status",
            json={"status": "disabled"},
            headers=owner_headers,
        )
        assert disabled.status_code == 200, disabled.text
        assert member.get("/api/scans", headers=member_headers).status_code == 401
    finally:
        member.close()
        owner.close()
        app.state.repository.close()


def test_api_logout_revokes_a_warm_session(tmp_path) -> None:
    app, owner, _credentials, _database = _fixture(tmp_path)
    organization_id = _organization_id(app)
    member, _user_id, csrf = _invite_member(
        app,
        owner,
        _login_headers(owner),
        organization_id,
        "logout@example.test",
    )
    member_headers = {"X-Chinescan-Organization-Id": organization_id}
    try:
        assert member.get("/api/scans", headers=member_headers).status_code == 200
        logout = member.post(
            "/api/auth/logout",
            headers={
                "Origin": str(member.base_url).rstrip("/"),
                "X-CSRF-Token": csrf,
            },
        )
        assert logout.status_code == 200, logout.text
        assert member.get("/api/scans", headers=member_headers).status_code == 401
    finally:
        member.close()
        owner.close()
        app.state.repository.close()


def test_warm_authorization_cache_is_scoped_to_requested_organization(tmp_path) -> None:
    app, owner, _credentials, _database = _fixture(tmp_path)
    owner_headers = _login_headers(owner)
    owner_id = str(app.state.local_operator_user_id)
    first_org = _organization_id(app)
    second_org = app.state.organization_service.create_organization(
        owner_id, "Second workspace", f"second-{uuid4().hex[:12]}"
    )["id"]
    member, user_id, _csrf = _invite_member(
        app, owner, owner_headers, first_org, "switcher@example.test"
    )
    app.state.organization_service.add_member(owner_id, second_org, user_id, "admin")
    for org_id, scan_id in ((first_org, "scan-first"), (second_org, "scan-second")):
        with app.state.repository.member_context(org_id, user_id, write=True):
            app.state.repository.save(
                "scan",
                scan_id,
                {
                    "scan_id": scan_id,
                    "target_id": f"target-{scan_id}",
                    "scanner": "unit",
                    "started_at": datetime.now(UTC).isoformat(),
                    "status": "complete",
                },
            )
    try:
        first = member.get("/api/scans", headers={"X-Chinescan-Organization-Id": first_org})
        second = member.get("/api/scans", headers={"X-Chinescan-Organization-Id": second_org})
        assert first.status_code == second.status_code == 200
        first_ids = {row["scan_id"] for row in first.json()["items"]}
        second_ids = {row["scan_id"] for row in second.json()["items"]}
        assert "scan-first" in first_ids and "scan-second" not in first_ids
        assert "scan-second" in second_ids and "scan-first" not in second_ids
    finally:
        member.close()
        owner.close()
        app.state.repository.close()


def test_concurrent_http_requests_keep_two_users_and_orgs_isolated(tmp_path) -> None:
    app, owner, _credentials, _database = _fixture(tmp_path)
    owner_headers = _login_headers(owner)
    owner_id = str(app.state.local_operator_user_id)
    organizations = [
        _organization_id(app),
        app.state.organization_service.create_organization(
            owner_id, "Second workspace", f"parallel-{uuid4().hex[:12]}"
        )["id"],
    ]
    work: list[tuple[TestClient, str, str]] = []
    for index, org_id in enumerate(organizations):
        email = f"parallel-{index}@example.test"
        member, user_id, _csrf = _invite_member(app, owner, owner_headers, org_id, email)
        scan_id = f"scan-user-{index}"
        with app.state.repository.member_context(org_id, user_id, write=True):
            app.state.repository.save(
                "scan",
                scan_id,
                {
                    "scan_id": scan_id,
                    "target_id": f"target-{scan_id}",
                    "scanner": "unit",
                    "started_at": datetime.now(UTC).isoformat(),
                    "status": "complete",
                },
            )
        work.append((member, org_id, scan_id))
    barrier = threading.Barrier(2)

    def read(item: tuple[TestClient, str, str]) -> list[str]:
        client, organization_id, _expected = item
        barrier.wait(timeout=5)
        response = client.get(
            "/api/scans", headers={"X-Chinescan-Organization-Id": organization_id}
        )
        assert response.status_code == 200, response.text
        return [row["scan_id"] for row in response.json()["items"]]

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(read, work))
        assert "scan-user-0" in results[0] and "scan-user-1" not in results[0]
        assert "scan-user-1" in results[1] and "scan-user-0" not in results[1]
    finally:
        for client, _org_id, _scan_id in work:
            client.close()
        owner.close()
        app.state.repository.close()
