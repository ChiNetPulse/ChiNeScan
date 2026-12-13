from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError
from typer.testing import CliRunner

from chinescan.cli.app import app
from chinescan.core.errors import StorageError
from chinescan.core.storage.owner_migration import (
    ADMIN_ORGANIZATION_NAME,
    owner_migration_report,
)
from chinescan.core.storage.sqlite import SQLiteRepository, metadata


def _connection():
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE users (id TEXT PRIMARY KEY, platform_role TEXT NOT NULL, "
            "status TEXT NOT NULL)"
        )
        connection.exec_driver_sql(
            "CREATE TABLE organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL, "
            "owner_user_id TEXT NOT NULL)"
        )
        connection.exec_driver_sql(
            "CREATE TABLE records (record_type TEXT, record_id TEXT, payload TEXT, "
            "PRIMARY KEY(record_type, record_id))"
        )
        connection.exec_driver_sql(
            "CREATE TABLE record_ownership (record_type TEXT, record_id TEXT, "
            "organization_id TEXT NOT NULL, PRIMARY KEY(record_type, record_id))"
        )
        connection.exec_driver_sql("INSERT INTO users VALUES ('owner-1', 'superuser', 'active')")
        connection.exec_driver_sql(
            "INSERT INTO organizations VALUES ('org-1', ?, 'owner-1')",
            ("ChineScan Administration",),
        )
        connection.exec_driver_sql("INSERT INTO records VALUES ('scan', 'scan-1', '{}')")
        connection.exec_driver_sql(
            "INSERT INTO record_ownership VALUES ('scan', 'scan-1', 'org-1')"
        )
    return engine


def test_owner_migration_report_counts_rows_without_writing() -> None:
    engine = _connection()
    try:
        with engine.connect() as connection:
            report = owner_migration_report(connection)
            scan_row = connection.exec_driver_sql(
                "SELECT record_type, record_id FROM records"
            ).one()
        assert report["ready"] is True
        assert report["owner_user_id"] == "owner-1"
        assert report["counts"] == {
            "organizations": 1,
            "administration_organizations": 1,
            "users": 1,
            "other_users": 0,
            "orphan_rows": 0,
        }
        assert {item["table"]: item["rows"] for item in report["tables"]} == {
            "records": 1,
            "record_ownership": 1,
        }
        assert scan_row == ("scan", "scan-1")
    finally:
        engine.dispose()


def test_owner_migration_report_blocks_multi_user_and_orphaned_rows() -> None:
    engine = _connection()
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("INSERT INTO users VALUES ('other-1', 'user', 'active')")
            connection.exec_driver_sql("INSERT INTO records VALUES ('finding', 'orphan-1', '{}')")
        with engine.connect() as connection:
            report = owner_migration_report(connection)
        assert report["ready"] is False
        assert report["counts"]["users"] == 2
        assert report["counts"]["other_users"] == 1
        assert report["counts"]["orphan_rows"] == 1
        assert any("exactly one user account" in item for item in report["blockers"])
        assert any("no organization owner" in item for item in report["blockers"])
    finally:
        engine.dispose()


def _legacy_database(tmp_path: Path, *, second_owner: bool = False) -> tuple[Path, Config]:
    database = tmp_path / "legacy-owner.sqlite3"
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", f"sqlite:///{database.as_posix()}")
    command.upgrade(config, "0016_phase6_governance")
    engine = create_engine(f"sqlite:///{database.as_posix()}")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record) -> None:
        connection.execute("PRAGMA foreign_keys=ON")

    now = "2026-12-09T00:00:00+00:00"
    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO users "
                    "(id,email_normalized,display_name,status,platform_role,auth_epoch,"
                    "created_at,updated_at) "
                    "VALUES ('owner-1','owner@example.test','Owner','active','superuser',"
                    "'epoch',:now,:now)"
                ),
                {"now": now},
            )
            connection.execute(
                text(
                    "INSERT INTO organizations "
                    "(id,name,slug,status,owner_user_id,created_at,updated_at) "
                    "VALUES ('org-1',:name,'chinescan-administration','active','owner-1',:now,:now)"
                ),
                {"name": ADMIN_ORGANIZATION_NAME, "now": now},
            )
            connection.execute(
                text(
                    "INSERT INTO organization_memberships "
                    "(id,organization_id,user_id,role,status,created_at,updated_at) "
                    "VALUES ('member-1','org-1','owner-1','owner','active',:now,:now)"
                ),
                {"now": now},
            )
            connection.execute(
                text(
                    "INSERT INTO records (record_type,record_id,payload) "
                    "VALUES ('scan','scan-1',:payload)"
                ),
                {"payload": '{"created_by":"legacy-user"}'},
            )
            connection.execute(
                text(
                    "INSERT INTO record_ownership "
                    "(record_type,record_id,organization_id,created_at) "
                    "VALUES ('scan','scan-1','org-1',:now)"
                ),
                {"now": now},
            )
            if second_owner:
                connection.execute(
                    text(
                        "INSERT INTO users "
                        "(id,email_normalized,display_name,status,platform_role,auth_epoch,"
                        "created_at,updated_at) "
                        "VALUES ('owner-2','other@example.test','Other','active','user',"
                        "'epoch-2',:now,:now)"
                    ),
                    {"now": now},
                )
    finally:
        engine.dispose()
    return database, config


def test_owner_migration_adds_not_null_owner_to_tenant_tables_and_is_idempotent(
    tmp_path: Path,
) -> None:
    from chinescan.core.storage.recovery import _verify_database

    database, config = _legacy_database(tmp_path)
    engine = create_engine(f"sqlite:///{database.as_posix()}")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE record_ownership ADD COLUMN owner_user_id TEXT")
            connection.exec_driver_sql(
                "UPDATE record_ownership SET owner_user_id='legacy-record-owner'"
            )
    finally:
        engine.dispose()
    command.upgrade(config, "0017_owner_user_id")
    command.upgrade(config, "0017_owner_user_id")
    engine = create_engine(f"sqlite:///{database.as_posix()}")
    try:
        present = set(inspect(engine).get_table_names())
        targets = {
            name
            for name, table in metadata.tables.items()
            if name in present and ("organization_id" in table.c or name == "records")
        }
        targets.update({"organization_bootstrap_reports", "worker_leases"})
        for name in targets:
            if name not in present:
                continue
            column = next(
                item
                for item in inspect(engine).get_columns(name)
                if item["name"] == "owner_user_id"
            )
            assert column["nullable"] is False, name
        with engine.connect() as connection:
            owner_ids = (
                connection.execute(text("SELECT DISTINCT owner_user_id FROM records"))
                .scalars()
                .all()
            )
            relationship_owners = (
                connection.execute(text("SELECT DISTINCT owner_user_id FROM record_ownership"))
                .scalars()
                .all()
            )
            payload = connection.execute(
                text("SELECT payload FROM records WHERE record_type='scan' AND record_id='scan-1'")
            ).scalar_one()
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert owner_ids == ["owner-1"]
        assert relationship_owners == ["owner-1"]
        assert payload == '{"created_by":"legacy-user"}'
        assert revision == "0017_owner_user_id"
        structural, verified_revision, _issues, unsupported = _verify_database(database)
        assert structural == ()
        assert verified_revision == "0017_owner_user_id", unsupported
        assert unsupported is None
    finally:
        engine.dispose()


def test_owner_default_removal_preserves_data_and_requires_explicit_writer_identity(
    tmp_path: Path,
) -> None:
    from chinescan.core.storage.recovery import _verify_database

    database, config = _legacy_database(tmp_path)
    command.upgrade(config, "0017_owner_user_id")
    command.upgrade(config, "0018_owner_defaults_removed")
    repository = SQLiteRepository(database)
    try:
        with repository.authorized_request_context("org-1", "owner-1", write=True):
            repository.save("scan", "scan-created-after-default-removal", {"value": "synthetic"})
            assert repository.get("scan", "scan-created-after-default-removal") is not None
        with repository.engine.connect() as connection:
            record = connection.execute(
                text(
                    "SELECT owner_user_id, payload FROM records "
                    "WHERE record_type='scan' AND record_id='scan-1'"
                )
            ).one()
            inserted_owner = connection.execute(
                text(
                    "SELECT owner_user_id FROM records "
                    "WHERE record_type='scan' AND record_id='scan-created-after-default-removal'"
                )
            ).scalar_one()
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert record == ("owner-1", '{"created_by":"legacy-user"}')
        assert inserted_owner == "owner-1"
        assert revision == "0018_owner_defaults_removed"
        with repository.engine.connect() as connection:
            table_names = (
                connection.execute(
                    text(
                        "SELECT name FROM sqlite_master WHERE type='table' "
                        "AND name <> 'organizations'"
                    )
                )
                .scalars()
                .all()
            )
            for table_name in table_names:
                columns = inspect(connection).get_columns(table_name)
                if any(column["name"] == "owner_user_id" for column in columns):
                    owner_column = next(
                        column for column in columns if column["name"] == "owner_user_id"
                    )
                    assert owner_column["default"] is None, table_name
        # A cached owner ID alone is not authority for an insert or worker job.
        repository._local_operator_user_id = "owner-1"
        with pytest.raises(StorageError, match="authenticated user identity"):
            with repository.engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO records (record_type,record_id,payload) "
                        "VALUES ('scan','identity-omitted','{}')"
                    )
                )
        structural, verified_revision, _issues, unsupported = _verify_database(database)
        assert structural == ()
        assert verified_revision == "0018_owner_defaults_removed", unsupported
        assert unsupported is None
    finally:
        repository.close()


def test_insert_owner_enforcement_covers_every_owner_column_table(tmp_path: Path) -> None:
    from types import SimpleNamespace

    database, config = _legacy_database(tmp_path)
    command.upgrade(config, "0018_owner_defaults_removed")
    repository = SQLiteRepository(database)
    try:
        context = SimpleNamespace(
            dialect=SimpleNamespace(paramstyle="qmark"),
            compiled=SimpleNamespace(positiontup=["id"]),
        )
        with repository.authorized_request_context("org-1", "owner-1", write=True):
            for table_name in repository._owner_tables:
                statement, parameters = repository._before_cursor_execute(
                    None,
                    None,
                    f'INSERT INTO "{table_name}" ("id") VALUES (?)',
                    ("synthetic-id",),
                    context,
                    False,
                )
                assert "owner_user_id" in statement, table_name
                assert parameters == ("synthetic-id", "owner-1"), table_name
    finally:
        repository.close()


def test_insert_owner_enforcement_parses_pyformat_placeholders(tmp_path: Path) -> None:
    from types import SimpleNamespace

    database, config = _legacy_database(tmp_path)
    command.upgrade(config, "0018_owner_defaults_removed")
    repository = SQLiteRepository(database)
    try:
        context = SimpleNamespace(
            dialect=SimpleNamespace(paramstyle="pyformat"),
            compiled=None,
        )
        with repository.authorized_request_context("org-1", "owner-1", write=True):
            statement, parameters = repository._before_cursor_execute(
                None,
                None,
                "INSERT INTO records (record_type, record_id, payload) "
                "VALUES (%(record_type)s, %(record_id)s, CAST(%(payload)s AS json))",
                {"record_type": "scan", "record_id": "scan-1", "payload": "{}"},
                context,
                False,
            )
        assert "record_type, record_id, payload, owner_user_id" in statement
        assert "CAST(%(payload)s AS json), %(owner_user_id)s" in statement
        assert parameters["owner_user_id"] == "owner-1"
    finally:
        repository.close()


def test_owner_default_downgrade_refuses_other_owner_without_changing_data(
    tmp_path: Path,
) -> None:
    database, config = _legacy_database(tmp_path)
    command.upgrade(config, "0017_owner_user_id")
    command.upgrade(config, "0018_owner_defaults_removed")
    engine = create_engine(f"sqlite:///{database.as_posix()}")
    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO records (record_type,record_id,payload,owner_user_id) "
                    "VALUES ('scan','partner-scan','{}','partner-user')"
                )
            )
        before = engine.connect()
        try:
            before_rows = before.execute(
                text("SELECT record_id,owner_user_id,payload FROM records ORDER BY record_id")
            ).all()
        finally:
            before.close()
        with pytest.raises(RuntimeError, match="outside the administration owner"):
            command.downgrade(config, "0017_owner_user_id")
        with engine.connect() as connection:
            after_rows = connection.execute(
                text("SELECT record_id,owner_user_id,payload FROM records ORDER BY record_id")
            ).all()
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert after_rows == before_rows
        assert revision == "0018_owner_defaults_removed"
    finally:
        engine.dispose()


def test_owner_default_downgrade_restores_default_without_changing_owner_rows(
    tmp_path: Path,
) -> None:
    database, config = _legacy_database(tmp_path)
    command.upgrade(config, "0018_owner_defaults_removed")
    engine = create_engine(f"sqlite:///{database.as_posix()}")
    try:
        with engine.connect() as connection:
            before = connection.execute(
                text("SELECT record_type,record_id,payload,owner_user_id FROM records")
            ).all()
        command.downgrade(config, "0017_owner_user_id")
        with engine.connect() as connection:
            after = connection.execute(
                text("SELECT record_type,record_id,payload,owner_user_id FROM records")
            ).all()
            owner_column = next(
                column
                for column in inspect(connection).get_columns("records")
                if column["name"] == "owner_user_id"
            )
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert after == before
        assert owner_column["default"] == "'owner-1'"
        assert revision == "0017_owner_user_id"
    finally:
        engine.dispose()


def test_owner_access_and_worker_claim_are_bound_to_migrated_owner(tmp_path: Path) -> None:
    database, config = _legacy_database(tmp_path)
    command.upgrade(config, "0017_owner_user_id")
    repository = SQLiteRepository(database)
    try:
        with repository.engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO users "
                    "(id,email_normalized,display_name,status,platform_role,auth_epoch,"
                    "created_at,updated_at) VALUES "
                    "('other-1','other@example.test','Other','active','user','epoch-2',:now,:now)"
                ),
                {"now": "2026-12-09T00:00:00+00:00"},
            )
        job_values = {
            "id": "durable-owner-job",
            "organization_id": "org-1",
            "engagement_id": "legacy-engagement",
            "requester_user_id": "owner-1",
            "asset_id": "legacy-asset",
            "target": "example.test",
            "asset_type": "domain",
            "technique": "service_fingerprint",
            "action_class": "passive",
            "scope_revision_id": "legacy-scope",
            "authorization_id": "legacy-authorization",
            "policy_decision_id": "legacy-decision",
            "request_digest": "digest",
            "execution_context": "{}",
            "idempotency_key": "durable-owner-job",
            "status": "queued",
            "created_at": "2026-12-09T00:00:00+00:00",
            "expires_at": "2026-12-10T00:00:00+00:00",
            "owner_user_id": "owner-1",
        }
        names = ",".join(job_values)
        bind_names = ",".join(f":{name}" for name in job_values)
        with repository.authorized_request_context("org-1", "owner-1", write=True):
            with repository.engine.connect() as connection:
                connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
                connection.commit()
                connection.exec_driver_sql(
                    f"INSERT INTO execution_jobs ({names}) VALUES ({bind_names})", job_values
                )
                connection.commit()
        with repository.authorized_request_context("org-1", "owner-1", write=True):
            assert repository.get("scan", "scan-1") == {"created_by": "legacy-user"}
            repository.save("scan", "scan-1", {"created_by": "legacy-user", "status": "updated"})
            repository.save(
                "malware_job",
                "job-owner-1",
                {
                    "status": "queued",
                    "created_at": "2026-12-09T00:00:00+00:00",
                    "requesting_user_id": "owner-1",
                    "requesting_organization_id": "org-1",
                },
            )
        with repository.authorized_request_context("org-1", "other-1", write=True):
            assert repository.get("scan", "scan-1") is None
            with pytest.raises(IntegrityError):
                repository.save("scan", "scan-1", {"status": "tampered"})
            assert (
                repository.claim_next_malware_job("2026-12-09T00:01:00+00:00", "job-owner-1")
                is None
            )
            from types import SimpleNamespace

            from chinescan.core.execution_governance import ExecutionGovernanceService

            governance = ExecutionGovernanceService.__new__(ExecutionGovernanceService)
            governance.security = SimpleNamespace(repository=repository)
            governance.engine = repository.engine
            assert governance.claim_job("durable-owner-job", "other-worker") is None
            with repository.engine.connect() as connection:
                assert (
                    connection.execute(
                        text("SELECT status FROM execution_jobs WHERE id='durable-owner-job'")
                    ).scalar_one()
                    == "queued"
                )
        with repository.authorized_request_context("org-1", "owner-1", write=True):
            claimed = repository.claim_next_malware_job("2026-12-09T00:02:00+00:00", "job-owner-1")
            assert claimed is not None
            assert claimed["status"] == "running"
            assert claimed["started_at"] == "2026-12-09T00:02:00+00:00"
    finally:
        repository.close()


def test_owner_migration_rejects_other_accounts_before_adding_columns(tmp_path: Path) -> None:
    database, config = _legacy_database(tmp_path, second_owner=True)
    with pytest.raises(RuntimeError, match="expected exactly one user account"):
        command.upgrade(config, "0017_owner_user_id")
    engine = create_engine(f"sqlite:///{database.as_posix()}")
    try:
        assert "owner_user_id" not in {
            item["name"] for item in inspect(engine).get_columns("records")
        }
        with engine.connect() as connection:
            assert connection.execute(text("SELECT count(*) FROM users")).scalar_one() == 2
            assert connection.execute(text("SELECT count(*) FROM records")).scalar_one() == 1
    finally:
        engine.dispose()


def test_owner_migration_rolls_back_schema_changes_when_a_row_update_fails(
    tmp_path: Path,
) -> None:
    database, config = _legacy_database(tmp_path)
    engine = create_engine(f"sqlite:///{database.as_posix()}")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE record_ownership ADD COLUMN owner_user_id TEXT")
            connection.exec_driver_sql("UPDATE record_ownership SET owner_user_id='legacy-owner'")
            connection.exec_driver_sql(
                "CREATE TRIGGER reject_owner_reassignment "
                "BEFORE UPDATE ON record_ownership "
                "BEGIN SELECT RAISE(ABORT, 'forced test failure'); END"
            )
    finally:
        engine.dispose()

    with pytest.raises(Exception, match="forced test failure"):
        command.upgrade(config, "0017_owner_user_id")

    engine = create_engine(f"sqlite:///{database.as_posix()}")
    try:
        assert "owner_user_id" not in {
            item["name"] for item in inspect(engine).get_columns("execution_jobs")
        }
        with engine.connect() as connection:
            legacy_owner = connection.execute(
                text("SELECT owner_user_id FROM record_ownership")
            ).scalar_one()
        assert legacy_owner == "legacy-owner"
    finally:
        engine.dispose()


def test_cli_preflight_is_read_only_and_migration_requires_copy_confirmation(
    tmp_path: Path,
) -> None:
    database, _config = _legacy_database(tmp_path)
    runner = CliRunner()
    report = runner.invoke(
        app,
        ["db", "owner-migration-report", "--database-path", str(database), "--format", "json"],
    )
    assert report.exit_code == 0, report.output
    assert '"owner_user_id": "owner-1"' in report.output
    blocked = runner.invoke(app, ["db", "migrate-owner", "--database-path", str(database)])
    assert blocked.exit_code == 2
    assert "Refusing migration without --apply-to-copy" in blocked.output
    engine = create_engine(f"sqlite:///{database.as_posix()}")
    try:
        assert "owner_user_id" not in {
            item["name"] for item in inspect(engine).get_columns("records")
        }
        with engine.connect() as connection:
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0016_phase6_governance"
    finally:
        engine.dispose()
    applied = runner.invoke(
        app,
        [
            "db",
            "migrate-owner",
            "--database-path",
            str(database),
            "--apply-to-copy",
        ],
    )
    assert applied.exit_code == 0, applied.output
    assert "Owner migration applied to the selected copy" in applied.output
    repeated = runner.invoke(
        app,
        [
            "db",
            "migrate-owner",
            "--database-path",
            str(database),
            "--apply-to-copy",
        ],
    )
    assert repeated.exit_code == 0, repeated.output
    assert "already applied" in repeated.output
