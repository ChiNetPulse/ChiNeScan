"""Monthly plan quotas and account plan enforcement."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from uuid import uuid4

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, text

from chinescan.core.accounts import generate_totp_code
from chinescan.core.config.settings import Settings
from chinescan.core.entitlements import (
    EntitlementError,
    finalize_usage,
    reconcile_stale_usage_reservations,
    reserve_rate_limit,
    reserve_usage,
    run_free_code_retention,
    usage_summary,
)
from chinescan.core.identity import IdentityError
from chinescan.core.storage.sqlite import records, users
from chinescan.web.app import COOKIE_NAME, create_app
from chinescan.web.auth import create_operator
from chinescan.web.log_jobs import LogJobManager, LogSourceRegistry


def _app_with_plans(tmp_path: Path, settings=None):
    credential = tmp_path / "operator.json"
    create_operator(credential, "owner@example.test", "Synthetic passphrase 71! Runtime")
    app = create_app(
        tmp_path / "database.sqlite3", credential, serve_frontend=False, settings=settings
    )
    owner_id = app.state.organization_service.operator_user_id
    assert owner_id
    config = app.state.repository._alembic_config(
        f"sqlite:///{app.state.repository.path.as_posix()}"
    )
    with (
        app.state.repository.identity_context(owner_id),
        app.state.repository.engine.begin() as connection,
    ):
        connection.execute(text("UPDATE organizations SET name = 'ChiNeScan Administration'"))
    command.upgrade(config, "0019_platform_partner_role")
    command.upgrade(config, "0021_user_plans_and_usage")
    app.state.repository._owner_migration_applied = True
    app.state.repository._record_plan_attribution_applied = True
    app.state.repository._refresh_owner_tables()
    app.state.identity_service.refresh_schema_compatibility()
    return app, owner_id


def _login(client: TestClient, email: str, password: str) -> str:
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
        headers={"Origin": "http://127.0.0.1"},
    )
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def _user(app, plan: str = "free", role: str = "user") -> str:
    user_id = str(uuid4())
    stamp = datetime.now(UTC).isoformat()
    with app.state.repository.engine.begin() as connection:
        connection.execute(
            insert(users).values(
                id=user_id,
                email_normalized=f"{user_id[:8]}@example.test",
                display_name="Synthetic user",
                status="active",
                platform_role=role,
                plan=plan,
                auth_epoch="synthetic-epoch",
                created_at=stamp,
                updated_at=stamp,
            )
        )
    return user_id


def test_monthly_reservations_allow_tenth_and_refuse_eleventh(tmp_path: Path) -> None:
    app, owner_id = _app_with_plans(tmp_path)
    try:
        default_limits = Settings(_env_file=None)
        assert default_limits.free_code_scans_per_month == 10
        assert default_limits.free_code_max_upload_bytes == 25 * 1024 * 1024
        assert default_limits.free_code_max_files_per_upload == 2_000
        assert default_limits.free_code_concurrent_jobs == 1
        user_id = _user(app)
        with app.state.repository.identity_context(user_id):
            for count in range(1, 11):
                reserve_usage(app.state.repository, user_id, "code_assessment", scan_limit=10)
                if count in {9, 10}:
                    assert (
                        usage_summary(app.state.repository, user_id)["modules"]["code_assessment"][
                            "used"
                        ]
                        == count
                    )
            with pytest.raises(EntitlementError, match="resets at the next UTC month") as error:
                reserve_usage(app.state.repository, user_id, "code_assessment", scan_limit=10)
            assert error.value.code == "monthly_scan_limit"
            assert (
                usage_summary(app.state.repository, user_id)["modules"]["code_assessment"]["used"]
                == 10
            )
        with app.state.repository.identity_context(owner_id):
            assert (
                usage_summary(app.state.repository, user_id)["modules"]["code_assessment"]["used"]
                == 10
            )
    finally:
        app.state.repository.close()


def test_default_free_upload_and_concurrent_job_limits_are_http_errors(tmp_path: Path) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    owner_password = "Synthetic passphrase 71! Runtime"
    email = f"limited-{uuid4().hex[:8]}@example.test"
    try:
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51221)) as owner,
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51222)) as public,
        ):
            owner_csrf = _login(owner, "owner@example.test", owner_password)
            invited = owner.post(
                "/api/auth/invitations/user",
                json={"email": email},
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": owner_csrf},
            )
            assert invited.status_code == 201, invited.text
            invitation = invited.json()
            token = (
                invitation.get("invitation_token") or invitation["invitation_url"].split("#", 1)[1]
            )
            accepted = public.post(
                "/api/auth/invitations/accept",
                json={
                    "token": token,
                    "email": email,
                    "password": "Free user strong password 75!",
                },
                headers={"Origin": "http://127.0.0.1"},
            )
            assert accepted.status_code == 200, accepted.text
            headers = {
                "Origin": "http://127.0.0.1",
                "X-CSRF-Token": accepted.json()["csrf_token"],
            }
            for expected_files, expected_bytes in (
                (1, 25 * 1024 * 1024 + 1),
                (2_001, 1),
            ):
                refused = public.post(
                    "/api/projects/upload-sessions",
                    json={
                        "name": "Synthetic over-limit upload",
                        "approved": True,
                        "expected_file_count": expected_files,
                        "expected_total_bytes": expected_bytes,
                    },
                    headers=headers,
                )
                assert refused.status_code == 402
                assert refused.json()["detail"]["code"] == "upload_limit_exceeded"
                assert "2000 files" in refused.json()["detail"]["message"]
                assert "26214400 bytes" in refused.json()["detail"]["message"]

            created = public.post(
                "/api/projects/upload-folder",
                json={
                    "name": "Synthetic project",
                    "approved": True,
                    "files": [{"path": "sample.py", "content_base64": "cHJpbnQoJ29rJyk="}],
                },
                headers=headers,
            )
            assert created.status_code == 201, created.text
            public_id = app.state.organization_service.user_id_for_email(email)
            assert public_id
            with app.state.repository.identity_context(public_id):
                reserve_usage(
                    app.state.repository,
                    public_id,
                    "code_assessment",
                    scan_limit=10,
                    concurrent_limit=1,
                )
            refused_job = public.post(
                f"/api/projects/{created.json()['project_id']}/code-jobs", headers=headers
            )
            assert refused_job.status_code == 429
            assert refused_job.json()["detail"]["code"] == "concurrent_job_limit"
    finally:
        app.state.repository.close()


def test_failed_job_with_no_work_does_not_use_a_monthly_scan(tmp_path: Path) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    try:
        user_id = _user(app)
        with app.state.repository.identity_context(user_id):
            event_id = reserve_usage(
                app.state.repository, user_id, "code_assessment", scan_limit=10
            )
            finalize_usage(
                app.state.repository,
                event_id,
                owner_user_id=user_id,
                job_id="synthetic-failed-job",
                did_work=False,
            )
            assert (
                usage_summary(app.state.repository, user_id)["modules"]
                .get("code_assessment", {})
                .get("used", 0)
                == 0
            )
    finally:
        app.state.repository.close()


def test_queued_log_job_is_finalized_by_worker_outcome(tmp_path: Path) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    manager: LogJobManager | None = None
    try:
        user_id = _user(app, plan="premium")
        config = tmp_path / "log-sources.toml"
        root = tmp_path / "logs"
        root.mkdir()
        config.write_text(
            f'[[sources]]\nid = "synthetic"\nname = "Synthetic"\nroot = "{root.as_posix()}"\n'
        )
        registry = LogSourceRegistry(config, [])
        manager = LogJobManager(app.state.repository, threading.RLock(), registry)
        with app.state.repository.identity_context(user_id):
            workspace = app.state.organization_service.create_organization(
                user_id, "Worker workspace", f"worker-{uuid4().hex[:12]}"
            )
        with app.state.repository.worker_identity_context(user_id, workspace["id"]):
            event_id = reserve_usage(app.state.repository, user_id, "log", scan_limit=100)
            job = manager.submit("synthetic", usage_event_id=event_id)
            config.write_text("sources = []\n")
            manager.start()
            deadline = time.monotonic() + 5
            completed = None
            while time.monotonic() < deadline:
                with app.state.repository.worker_identity_context(user_id, workspace["id"]):
                    completed = manager.get(job["job_id"])
                    summary = usage_summary(app.state.repository, user_id)
                if (
                    completed
                    and completed["status"] == "failed"
                    and summary["modules"].get("log", {}).get("active", 0) == 0
                ):
                    break
                time.sleep(0.01)
            assert completed is not None
            assert completed["status"] == "failed"
            assert (
                usage_summary(app.state.repository, user_id)["modules"]
                .get("log", {})
                .get("used", 0)
                == 0
            )
    finally:
        if manager is not None:
            manager.stop()
        app.state.repository.close()


def test_concurrent_last_slot_reservation_is_atomic(tmp_path: Path) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    try:
        user_id = _user(app)
        barrier = Barrier(2)

        def reserve() -> str:
            with app.state.repository.identity_context(user_id):
                barrier.wait()
                try:
                    reserve_usage(app.state.repository, user_id, "code_assessment", scan_limit=1)
                    return "reserved"
                except EntitlementError:
                    return "limited"

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: reserve(), range(2)))
        assert sorted(results) == ["limited", "reserved"]
        with app.state.repository.identity_context(user_id):
            assert (
                usage_summary(app.state.repository, user_id)["modules"]["code_assessment"]["used"]
                == 1
            )
    finally:
        app.state.repository.close()


def test_concurrent_job_limit_refuses_a_second_active_job(tmp_path: Path) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    try:
        user_id = _user(app)
        with app.state.repository.identity_context(user_id):
            event_id = reserve_usage(
                app.state.repository,
                user_id,
                "code_assessment",
                scan_limit=10,
                concurrent_limit=1,
            )
            with pytest.raises(EntitlementError) as error:
                reserve_usage(
                    app.state.repository,
                    user_id,
                    "code_assessment",
                    scan_limit=10,
                    concurrent_limit=1,
                )
            assert error.value.code == "concurrent_job_limit"
            assert error.value.status_code == 429
            finalize_usage(
                app.state.repository,
                event_id,
                owner_user_id=user_id,
                job_id="synthetic-completed-job",
                did_work=True,
            )
            summary = usage_summary(app.state.repository, user_id)
            assert summary["modules"]["code_assessment"] == {"used": 1, "active": 0}
    finally:
        app.state.repository.close()


def test_stale_reservations_reconcile_crashes_without_touching_live_jobs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    user_id = _user(app)
    try:
        now = datetime.now(UTC)
        with app.state.repository.identity_context(user_id):
            crashed = reserve_usage(
                app.state.repository,
                user_id,
                "code_assessment",
                scan_limit=10,
                concurrent_limit=1,
            )
            younger = reserve_usage(
                app.state.repository,
                user_id,
                "website_auditor",
                scan_limit=10,
                concurrent_limit=3,
            )
            live = reserve_usage(
                app.state.repository,
                user_id,
                "log",
                scan_limit=10,
                concurrent_limit=1,
            )
            orphaned_running = reserve_usage(
                app.state.repository,
                user_id,
                "malware",
                scan_limit=10,
                concurrent_limit=1,
            )
            with app.state.repository.engine.begin() as connection:
                stale_stamp = (now - timedelta(hours=3)).isoformat(timespec="microseconds")
                for event_id in (crashed, orphaned_running):
                    connection.execute(
                        text("UPDATE usage_events SET created_at = :created WHERE id = :id"),
                        {"created": stale_stamp, "id": event_id},
                    )
                connection.execute(
                    text("UPDATE usage_events SET created_at = :created WHERE id = :id"),
                    {
                        "created": (now - timedelta(hours=1)).isoformat(timespec="microseconds"),
                        "id": younger,
                    },
                )
            workspace = app.state.organization_service.create_organization(
                user_id, "Live job workspace", f"live-{uuid4().hex[:12]}"
            )
            with app.state.repository.worker_identity_context(user_id, workspace["id"]):
                app.state.repository.save(
                    "log_job",
                    "synthetic-live-job",
                    {
                        "job_id": "synthetic-live-job",
                        "usage_event_id": live,
                        "status": "running",
                    },
                )
                app.state.repository.save(
                    "malware_job",
                    "synthetic-orphaned-running-job",
                    {
                        "job_id": "synthetic-orphaned-running-job",
                        "usage_event_id": orphaned_running,
                        "status": "running",
                    },
                )
            assert (
                reconcile_stale_usage_reservations(
                    app.state.repository,
                    user_id,
                    stale_after_seconds=7_200,
                    now=now,
                    active_job_ids={"synthetic-live-job"},
                )
                == 2
            )
            with app.state.repository.engine.connect() as connection:
                live_payload = connection.execute(
                    select(records.c.payload).where(
                        records.c.record_type == "log_job",
                        records.c.record_id == "synthetic-live-job",
                    )
                ).scalar_one()
                states = {
                    row.id: row.outcome
                    for row in connection.execute(
                        text("SELECT id, outcome FROM usage_events WHERE id IN (:a, :b, :c, :d)"),
                        {"a": crashed, "b": younger, "c": live, "d": orphaned_running},
                    ).all()
                }
            assert live_payload["status"] == "running"
            assert live_payload["usage_event_id"] == live
            assert states == {
                crashed: "failed_no_work",
                younger: "reserved",
                live: "reserved",
                orphaned_running: "failed_no_work",
            }
            with pytest.raises(EntitlementError) as still_active:
                reserve_usage(
                    app.state.repository,
                    user_id,
                    "log",
                    scan_limit=10,
                    concurrent_limit=1,
                )
            assert still_active.value.code == "concurrent_job_limit"
            assert (
                reserve_usage(
                    app.state.repository,
                    user_id,
                    "code_assessment",
                    scan_limit=10,
                    concurrent_limit=1,
                )
                != crashed
            )
        assert "stale_usage_reservations_reconciled" in caplog.text
    finally:
        app.state.repository.close()


def test_startup_reconciles_old_usage_reservation(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    user_id = _user(app)
    try:
        with app.state.repository.identity_context(user_id):
            workspace = app.state.organization_service.create_organization(
                user_id,
                "Personal workspace",
                f"personal-{user_id.replace('-', '')[:20]}",
            )
            event_id = reserve_usage(
                app.state.repository, user_id, "code_assessment", scan_limit=10
            )
            with app.state.repository.engine.begin() as connection:
                connection.execute(
                    text("UPDATE usage_events SET created_at = :created WHERE id = :id"),
                    {
                        "created": (datetime.now(UTC) - timedelta(hours=3)).isoformat(
                            timespec="microseconds"
                        ),
                        "id": event_id,
                    },
                )
        assert workspace["id"]
        with TestClient(app, base_url="http://127.0.0.1"):
            with app.state.repository.identity_context(user_id):
                summary = usage_summary(app.state.repository, user_id)
            assert summary["modules"]["code_assessment"] == {"used": 0, "active": 0}, caplog.text
    finally:
        app.state.repository.close()


@pytest.mark.parametrize(
    ("bucket", "maximum", "window_seconds"),
    [("", 1, 60), ("invalid", 0, 60), ("invalid", 1, 0)],
)
def test_rate_limit_rejects_invalid_configuration(
    tmp_path: Path, bucket: str, maximum: int, window_seconds: int
) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    try:
        user_id = _user(app)
        with pytest.raises(ValueError, match="rate-limit settings are invalid"):
            reserve_rate_limit(
                app.state.repository,
                user_id,
                bucket,
                maximum=maximum,
                window_seconds=window_seconds,
            )
    finally:
        app.state.repository.close()


def test_rate_limit_rejects_disabled_accounts(tmp_path: Path) -> None:
    app, owner_id = _app_with_plans(tmp_path)
    user_id = _user(app)
    try:
        with (
            app.state.repository.identity_context(owner_id),
            app.state.repository.engine.begin() as db,
        ):
            db.execute(
                text("UPDATE users SET status = 'disabled' WHERE id = :user_id"),
                {"user_id": user_id},
            )
        with (
            app.state.repository.identity_context(user_id),
            pytest.raises(EntitlementError, match="Account is unavailable") as error,
        ):
            reserve_rate_limit(
                app.state.repository,
                user_id,
                "code_assessment",
                maximum=5,
                window_seconds=60,
            )
        assert error.value.code == "account_unavailable"
    finally:
        app.state.repository.close()


def test_retention_rejects_invalid_days_and_skips_ineligible_accounts(tmp_path: Path) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    free_user = _user(app)
    premium_user = _user(app, plan="premium")
    try:
        with pytest.raises(ValueError, match="retention_days must be positive"):
            run_free_code_retention(
                app.state.repository,
                free_user,
                app.state.project_service,
                retention_days=0,
                dry_run=True,
            )
        for user_id in (premium_user, str(uuid4())):
            assert run_free_code_retention(
                app.state.repository,
                user_id,
                app.state.project_service,
                retention_days=30,
                dry_run=True,
            ) == {"deleted_count": 0, "candidate_count": 0, "record_ids": []}
        assert run_free_code_retention(
            app.state.repository,
            free_user,
            app.state.project_service,
            retention_days=30,
            dry_run=True,
        ) == {"deleted_count": 0, "candidate_count": 0, "record_ids": []}
    finally:
        app.state.repository.close()


def test_usage_isolation_between_users(tmp_path: Path) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    try:
        user_a, user_b = _user(app), _user(app)
        with app.state.repository.identity_context(user_a):
            reserve_usage(app.state.repository, user_a, "code_assessment", scan_limit=10)
            assert (
                usage_summary(app.state.repository, user_a)["modules"]["code_assessment"]["used"]
                == 1
            )
            assert usage_summary(app.state.repository, user_b)["modules"] == {}
    finally:
        app.state.repository.close()


def test_identity_schema_is_cached_and_rejects_an_unsupported_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, owner_id = _app_with_plans(tmp_path)
    try:
        identity = app.state.identity_service
        assert identity.schema_revision == "0021_user_plans_and_usage"
        assert identity._has_plan_column is True

        def unexpected_reflection(*_args, **_kwargs):
            raise AssertionError("identity requests must use the startup schema cache")

        monkeypatch.setattr("chinescan.core.identity.inspect", unexpected_reflection)
        assert identity.account_plan(owner_id) == "unlimited"
        assert identity.authenticate("owner@example.test", "Synthetic passphrase 71! Runtime")
        monkeypatch.undo()

        monkeypatch.setattr(
            "chinescan.core.identity.MigrationContext.configure",
            staticmethod(
                lambda _connection: SimpleNamespace(
                    get_current_revision=lambda: "0015_durable_job_leases_actions"
                )
            ),
        )
        with pytest.raises(IdentityError, match="older than or incompatible"):
            identity.refresh_schema_compatibility()
        monkeypatch.setattr(
            "chinescan.core.identity.MigrationContext.configure",
            staticmethod(
                lambda _connection: SimpleNamespace(
                    get_current_revision=lambda: "0020_platform_invitations"
                )
            ),
        )
        monkeypatch.setattr(identity.engine.dialect, "name", "postgresql")
        with pytest.raises(IdentityError, match="must be at revision 0021"):
            identity.refresh_schema_compatibility()
    finally:
        app.state.repository.close()


def test_set_plan_and_account_plan_cover_authorization_and_account_states(tmp_path: Path) -> None:
    app, owner_id = _app_with_plans(tmp_path)
    public_id = _user(app)
    partner_id = _user(app, plan="unlimited", role="partner")
    try:
        identity = app.state.identity_service
        assert identity.account_plan(public_id) == "free"
        assert identity.account_plan("missing-user") is None
        assert identity.set_plan(public_id, public_id, "premium") is None
        with app.state.repository.identity_context(owner_id):
            assert identity.set_plan(owner_id, "missing-user", "premium") is None
            with pytest.raises(IdentityError, match="Plan must be"):
                identity.set_plan(owner_id, public_id, "unlimited")
            with pytest.raises(IdentityError, match="Only public user accounts"):
                identity.set_plan(owner_id, partner_id, "premium")
            changed = identity.set_plan(owner_id, public_id, "premium")
            assert changed is not None and changed["plan"] == "premium"
            assert identity.account_plan(public_id) == "premium"
            assert identity.set_plan(owner_id, public_id, "free")["plan"] == "free"
        with app.state.repository.identity_context(owner_id):
            with app.state.repository.engine.begin() as connection:
                connection.execute(
                    text("UPDATE users SET status = 'disabled' WHERE id = :user_id"),
                    {"user_id": public_id},
                )
        assert identity.account_plan(public_id) is None
    finally:
        app.state.repository.close()


def test_identity_totp_lifecycle_and_single_use_recovery_codes(tmp_path: Path) -> None:
    app, owner_id = _app_with_plans(tmp_path)
    identity = app.state.identity_service
    now = 1_800_000_000
    password = "Synthetic passphrase 71! Runtime"
    try:
        with app.state.repository.identity_context(owner_id):
            assert identity.totp_status(owner_id) == {
                "totp_enabled": False,
                "recovery_codes_remaining": 0,
            }
            secret = identity.start_totp_enrollment(owner_id, now=now)
            assert identity.confirm_totp_enrollment(owner_id, "000000", now=now) is None
            recovery_codes = identity.confirm_totp_enrollment(
                owner_id, generate_totp_code(secret, now=now), now=now
            )
            assert recovery_codes is not None and len(recovery_codes) == 10
            assert identity.totp_status(owner_id) == {
                "totp_enabled": True,
                "recovery_codes_remaining": 10,
            }
            assert identity.password_requires_totp("owner@example.test", password)
            assert identity.authenticate("owner@example.test", password) is None
            assert identity.authenticate(
                "owner@example.test",
                password,
                generate_totp_code(secret, now=now + 30),
                now=now + 30,
            )
            assert identity.verify_totp(owner_id, recovery_codes[0], now=now + 60)
            assert not identity.verify_totp(owner_id, recovery_codes[0], now=now + 90)
            replacement_codes = identity.regenerate_recovery_codes(
                owner_id, generate_totp_code(secret, now=now + 120), now=now + 120
            )
            assert replacement_codes is not None and len(replacement_codes) == 10
            assert identity.totp_status(owner_id)["recovery_codes_remaining"] == 10
            assert identity.disable_totp(
                owner_id, generate_totp_code(secret, now=now + 150), now=now + 150
            )
            assert identity.totp_status(owner_id) == {
                "totp_enabled": False,
                "recovery_codes_remaining": 0,
            }

            expired_secret = identity.start_totp_enrollment(owner_id, now=now)
            assert expired_secret
            assert (
                identity.confirm_totp_enrollment(
                    owner_id,
                    generate_totp_code(expired_secret, now=now),
                    now=now + 600,
                )
                is None
            )
            assert identity.totp_status(owner_id)["totp_enabled"] is False
    finally:
        app.state.repository.close()


def test_identity_password_change_rotates_auth_epoch_and_rejects_invalid_values(
    tmp_path: Path,
) -> None:
    app, owner_id = _app_with_plans(tmp_path)
    identity = app.state.identity_service
    try:
        with app.state.repository.identity_context(owner_id):
            with app.state.repository.engine.connect() as connection:
                before_epoch = connection.execute(
                    select(users.c.auth_epoch).where(users.c.id == owner_id)
                ).scalar_one()
            assert (
                identity.change_password(owner_id, "wrong password", "New password 76! Runtime")
                is None
            )
            with pytest.raises(IdentityError, match="Password"):
                identity.change_password(owner_id, "Synthetic passphrase 71! Runtime", "weak")
            new_epoch = identity.change_password(
                owner_id,
                "Synthetic passphrase 71! Runtime",
                "New strong passphrase 76! Runtime",
            )
            assert new_epoch and new_epoch != before_epoch
            assert (
                identity.authenticate("owner@example.test", "Synthetic passphrase 71! Runtime")
                is None
            )
            assert identity.authenticate("owner@example.test", "New strong passphrase 76! Runtime")
    finally:
        app.state.repository.close()


def test_database_rate_limit_is_atomic_and_per_user(tmp_path: Path) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    try:
        user_a, user_b = _user(app), _user(app)
        barrier = Barrier(2)

        def reserve(user_id: str) -> str:
            with app.state.repository.identity_context(user_id):
                barrier.wait()
                return (
                    "limited"
                    if reserve_rate_limit(
                        app.state.repository,
                        user_id,
                        "code_assessment",
                        maximum=1,
                        window_seconds=60,
                    )
                    else "reserved"
                )

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(reserve, [user_a, user_a]))
        assert sorted(results) == ["limited", "reserved"]
        with app.state.repository.identity_context(user_b):
            assert (
                reserve_rate_limit(
                    app.state.repository,
                    user_b,
                    "code_assessment",
                    maximum=1,
                    window_seconds=60,
                )
                is None
            )
    finally:
        app.state.repository.close()


def test_free_retention_dry_run_then_deletes_only_old_free_records(tmp_path: Path) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    try:
        free_user, premium_user = _user(app), _user(app, plan="premium")
        with app.state.repository.identity_context(free_user):
            free_org = app.state.organization_service.create_organization(
                free_user, "Free workspace", f"free-{uuid4().hex[:12]}"
            )
        with app.state.repository.identity_context(premium_user):
            premium_org = app.state.organization_service.create_organization(
                premium_user, "Premium workspace", f"premium-{uuid4().hex[:12]}"
            )
        project_ids = [str(uuid4()), str(uuid4())]
        for user_id, workspace, project_id in (
            (free_user, free_org, project_ids[0]),
            (premium_user, premium_org, project_ids[1]),
        ):
            with app.state.repository.worker_identity_context(user_id, workspace["id"]):
                app.state.repository.save(
                    "project",
                    project_id,
                    {
                        "project_id": project_id,
                        "name": "Synthetic project",
                        "kind": "local",
                        "root": str(tmp_path),
                        "configured_by": "file",
                    },
                )
                with app.state.repository.engine.begin() as connection:
                    connection.execute(
                        text(
                            "UPDATE record_ownership SET created_at = :created_at "
                            "WHERE owner_user_id = :owner_user_id AND record_type = 'project' "
                            "AND record_id = :record_id"
                        ),
                        {
                            "created_at": (datetime.now(UTC) - timedelta(days=31)).isoformat(
                                timespec="microseconds"
                            ),
                            "owner_user_id": user_id,
                            "record_id": project_id,
                        },
                    )
        with app.state.repository.worker_identity_context(free_user, free_org["id"]):
            with app.state.repository.engine.connect() as connection:
                plan_at_creation = connection.execute(
                    text(
                        "SELECT created_under_plan FROM record_ownership "
                        "WHERE owner_user_id = :owner_user_id AND record_type='project' "
                        "AND record_id = :record_id"
                    ),
                    {"owner_user_id": free_user, "record_id": project_ids[0]},
                ).scalar_one()
            assert plan_at_creation == "free"
            preview = run_free_code_retention(
                app.state.repository,
                free_user,
                app.state.project_service,
                retention_days=30,
                dry_run=True,
            )
            assert preview["candidate_count"] == 1
            assert app.state.repository.get("project", project_ids[0]) is not None
            deleted = run_free_code_retention(
                app.state.repository,
                free_user,
                app.state.project_service,
                retention_days=30,
                dry_run=False,
            )
            assert deleted["deleted_count"] == 1
            assert app.state.repository.get("project", project_ids[0]) is None
        with app.state.repository.worker_identity_context(premium_user, premium_org["id"]):
            assert app.state.repository.get("project", project_ids[1]) is not None
    finally:
        app.state.repository.close()


def test_retention_keeps_projects_with_new_scans_and_removes_upload_projects(
    tmp_path: Path,
) -> None:
    app, _owner_id = _app_with_plans(tmp_path)
    free_user = _user(app)
    try:
        with app.state.repository.identity_context(free_user):
            workspace = app.state.organization_service.create_organization(
                free_user, "Retention workspace", f"retention-{uuid4().hex[:12]}"
            )
        kept_project_id, upload_project_id = str(uuid4()), str(uuid4())
        recent_scan_id = str(uuid4())
        with app.state.repository.worker_identity_context(free_user, workspace["id"]):
            app.state.repository.save(
                "project",
                kept_project_id,
                {"project_id": kept_project_id, "name": "Kept", "kind": "local"},
            )
            app.state.repository.save(
                "scan", recent_scan_id, {"scan_id": recent_scan_id, "project_id": kept_project_id}
            )
            app.state.repository.save(
                "project",
                upload_project_id,
                {
                    "project_id": upload_project_id,
                    "name": "Managed upload",
                    "kind": "upload",
                    "configured_by": "dashboard",
                },
            )
            with app.state.repository.engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE record_ownership SET created_at = :created_at "
                        "WHERE owner_user_id = :owner_user_id AND record_type = 'project'"
                    ),
                    {
                        "created_at": (datetime.now(UTC) - timedelta(days=31)).isoformat(
                            timespec="microseconds"
                        ),
                        "owner_user_id": free_user,
                    },
                )

        class RecordingProjectService:
            def __init__(self) -> None:
                self.removed: list[tuple[str, str]] = []

            def remove(self, project_id: str, name: str) -> None:
                self.removed.append((project_id, name))

        project_service = RecordingProjectService()
        with app.state.repository.worker_identity_context(free_user, workspace["id"]):
            result = run_free_code_retention(
                app.state.repository,
                free_user,
                project_service,
                retention_days=30,
                dry_run=False,
            )
        assert result["candidate_count"] == 1
        assert result["deleted_count"] == 1
        with app.state.repository.worker_identity_context(free_user, workspace["id"]):
            assert app.state.repository.get("project", kept_project_id) is not None
            assert app.state.repository.get("scan", recent_scan_id) is not None
            assert app.state.repository.get("project", upload_project_id) is None
        assert project_service.removed == [(upload_project_id, "Managed upload")]
    finally:
        app.state.repository.close()


def test_owner_plan_switch_immediately_unlocks_premium_module(tmp_path: Path) -> None:
    app, owner_id = _app_with_plans(tmp_path)
    owner_password = "Synthetic passphrase 71! Runtime"
    public_email = f"public-{uuid4().hex[:8]}@example.test"
    try:
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51201)) as owner,
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51202)) as public,
        ):
            owner_csrf = _login(owner, "owner@example.test", owner_password)
            issued = owner.post(
                "/api/auth/invitations/user",
                json={"email": public_email},
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": owner_csrf},
            )
            assert issued.status_code == 201, issued.text
            delivery = issued.json()
            token = delivery.get("invitation_token") or delivery["invitation_url"].split("#", 1)[1]
            accepted = public.post(
                "/api/auth/invitations/accept",
                json={
                    "token": token,
                    "email": public_email,
                    "password": "Public user strong password 73!",
                },
                headers={"Origin": "http://127.0.0.1"},
            )
            assert accepted.status_code == 200, accepted.text
            public_id = app.state.organization_service.user_id_for_email(public_email)
            assert public_id
            assert public.cookies.get(COOKIE_NAME)
            assert public.get("/api/auth/me").json()["plan"] == "free"
            locked = public.post(
                "/api/website-auditor/scans",
                json={},
                headers={
                    "Origin": "http://127.0.0.1",
                    "X-CSRF-Token": accepted.json()["csrf_token"],
                },
            )
            assert locked.status_code == 402
            assert locked.json()["detail"]["code"] == "module_not_available_on_plan"
            self_change = public.patch(
                f"/api/auth/users/{public_id}/plan",
                json={"plan": "premium"},
                headers={
                    "Origin": "http://127.0.0.1",
                    "X-CSRF-Token": accepted.json()["csrf_token"],
                },
            )
            assert self_change.status_code == 403
            changed = owner.patch(
                f"/api/auth/users/{public_id}/plan",
                json={"plan": "premium"},
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": owner_csrf},
            )
            assert changed.status_code == 200, changed.text
            assert public.get("/api/auth/me").json()["plan"] == "premium"
            unlocked = public.post(
                "/api/website-auditor/scans",
                json={},
                headers={
                    "Origin": "http://127.0.0.1",
                    "X-CSRF-Token": accepted.json()["csrf_token"],
                },
            )
            assert unlocked.status_code != 402
            assert unlocked.status_code != 403
            owner_rows = owner.get("/api/auth/users").json()["items"]
            public_row = next(row for row in owner_rows if row["id"] == public_id)
            assert public_row["plan"] == "premium"
            assert public_row["usage"]["modules"]["website_auditor"]["used"] == 0
        assert owner_id
    finally:
        app.state.repository.close()


def test_owner_and_partner_are_not_limited_by_public_usage_quotas(tmp_path: Path) -> None:
    settings = Settings(_env_file=None, premium_website_auditor_scans_per_month=1)
    app, owner_id = _app_with_plans(tmp_path, settings)
    owner_password = "Synthetic passphrase 71! Runtime"
    partner_email = f"partner-{uuid4().hex[:8]}@example.test"
    try:
        with (
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51211)) as owner,
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 51212)) as partner,
        ):
            owner_csrf = _login(owner, "owner@example.test", owner_password)
            invitation = owner.post(
                "/api/auth/invitations/partner",
                json={"email": partner_email},
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": owner_csrf},
            )
            assert invitation.status_code == 201, invitation.text
            delivery = invitation.json()
            token = delivery.get("invitation_token") or delivery["invitation_url"].split("#", 1)[1]
            accepted = partner.post(
                "/api/auth/invitations/accept",
                json={
                    "token": token,
                    "email": partner_email,
                    "password": "Partner strong password 74!",
                },
                headers={"Origin": "http://127.0.0.1"},
            )
            assert accepted.status_code == 200, accepted.text
            partner_id = app.state.organization_service.user_id_for_email(partner_email)
            assert partner_id
            for user_id in (owner_id, partner_id):
                with app.state.repository.identity_context(user_id):
                    for _ in range(2):
                        reserve_usage(
                            app.state.repository,
                            user_id,
                            "website_auditor",
                            scan_limit=None,
                        )
            assert owner.get("/api/auth/me").json()["plan"] == "unlimited"
            assert partner.get("/api/auth/me").json()["plan"] == "unlimited"
            owner_response = owner.post(
                "/api/website-auditor/scans",
                json={},
                headers={"Origin": "http://127.0.0.1", "X-CSRF-Token": owner_csrf},
            )
            partner_response = partner.post(
                "/api/website-auditor/scans",
                json={},
                headers={
                    "Origin": "http://127.0.0.1",
                    "X-CSRF-Token": accepted.json()["csrf_token"],
                },
            )
            assert owner_response.status_code == 422
            assert partner_response.status_code == 422
            assert owner_response.status_code != 402
            assert partner_response.status_code != 402
    finally:
        app.state.repository.close()
