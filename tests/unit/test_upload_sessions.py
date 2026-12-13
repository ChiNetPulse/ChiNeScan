from __future__ import annotations

import base64
import logging
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from chinescan.core.upload_sessions import (
    SESSION_TTL_SECONDS,
    STAGING_SWEEP_MARGIN_SECONDS,
    UploadSessionManager,
)


class FakeProjects:
    def __init__(self, root: Path) -> None:
        self.managed_upload_directory = root / "uploads"
        self.managed_import_directory = root / "imports"
        self.managed_upload_directory.mkdir()
        self.managed_import_directory.mkdir()
        self.calls = 0

    def register_uploaded_folder(self, name: str, files: list[tuple[str, bytes]]) -> dict[str, str]:
        self.calls += 1
        return {"project_id": "project-1", "name": name, "file_count": str(len(files))}


def _encoded(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def test_start_sweeps_only_expired_manager_staging_directories(repository, tmp_path: Path) -> None:
    projects = FakeProjects(tmp_path)
    manager = UploadSessionManager(repository, projects)  # type: ignore[arg-type]
    expired_dir = manager.root / str(uuid4())
    expired_dir.mkdir()
    (expired_dir / "partial.bin").write_bytes(b"synthetic")
    old = datetime.now(UTC).timestamp() - SESSION_TTL_SECONDS - STAGING_SWEEP_MARGIN_SECONDS - 1
    os.utime(expired_dir, (old, old))
    fresh_dir = manager.root / str(uuid4())
    fresh_dir.mkdir()
    unknown_dir = manager.root / "not-a-manager-session"
    unknown_dir.mkdir()
    os.utime(unknown_dir, (old, old))

    manager.start()
    try:
        assert not expired_dir.exists()
        assert fresh_dir.is_dir()
        assert unknown_dir.is_dir()
    finally:
        manager.stop()


def test_start_sweep_does_not_follow_staging_symlink(repository, tmp_path: Path) -> None:
    projects = FakeProjects(tmp_path)
    manager = UploadSessionManager(repository, projects)  # type: ignore[arg-type]
    outside = tmp_path / "outside-target"
    outside.mkdir()
    sentinel = outside / "preserve.txt"
    sentinel.write_text("synthetic", encoding="utf-8")
    link = manager.root / str(uuid4())
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Directory symlinks are unavailable on this runner: {exc}")
    old = datetime.now(UTC).timestamp() - SESSION_TTL_SECONDS - STAGING_SWEEP_MARGIN_SECONDS - 1
    os.utime(outside, (old, old))

    manager.start()
    try:
        assert link.is_symlink()
        assert sentinel.read_text(encoding="utf-8") == "synthetic"
    finally:
        manager.stop()


def test_upload_session_batches_are_reorderable_and_complete_is_idempotent(
    repository, tmp_path: Path
) -> None:
    projects = FakeProjects(tmp_path)
    manager = UploadSessionManager(repository, projects)  # type: ignore[arg-type]
    created = manager.create("demo", 2, 2)

    manager.put_batch(
        created["upload_id"], 1, [{"path": "src/b.py", "content_base64": _encoded(b"b")}]
    )
    manager.put_batch(
        created["upload_id"], 0, [{"path": "src/a.py", "content_base64": _encoded(b"a")}]
    )
    result = manager.complete(created["upload_id"])

    assert result["project_id"] == "project-1"
    assert projects.calls == 1
    assert manager.complete(created["upload_id"]) == result
    assert projects.calls == 1


def test_upload_session_rejects_traversal_and_cleans_expired_staging(
    repository, tmp_path: Path
) -> None:
    projects = FakeProjects(tmp_path)
    manager = UploadSessionManager(repository, projects)  # type: ignore[arg-type]
    created = manager.create("demo", 1, 1)

    try:
        manager.put_batch(
            created["upload_id"],
            0,
            [{"path": "../secret.txt", "content_base64": _encoded(b"x")}],
        )
    except ValueError as exc:
        assert "invalid" in str(exc)
    else:
        raise AssertionError("path traversal was accepted")

    record = repository.get("upload_session", created["upload_id"])
    record["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    repository.save("upload_session", created["upload_id"], record)
    assert manager.cleanup_stale() == 1
    assert not Path(record["staging_directory"]).exists()
    assert repository.get("upload_session", created["upload_id"]) is None


def test_expired_sources_are_removed_but_active_projects_are_retained(
    repository, tmp_path: Path
) -> None:
    projects = FakeProjects(tmp_path)
    manager = UploadSessionManager(repository, projects)  # type: ignore[arg-type]
    expired_root = projects.managed_upload_directory / "expired"
    active_root = projects.managed_upload_directory / "active"
    malware_root = projects.managed_upload_directory / "malware-active"
    expired_root.mkdir()
    active_root.mkdir()
    malware_root.mkdir()
    expires_at = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    repository.save(
        "project",
        "expired-project",
        {
            "project_id": "expired-project",
            "kind": "upload",
            "source_status": "available",
            "source_expires_at": expires_at,
            "root": str(expired_root),
        },
    )
    repository.save(
        "project",
        "active-project",
        {
            "project_id": "active-project",
            "kind": "upload",
            "source_status": "available",
            "source_expires_at": expires_at,
            "root": str(active_root),
        },
    )
    repository.save(
        "project",
        "malware-active-project",
        {
            "project_id": "malware-active-project",
            "kind": "upload",
            "source_status": "available",
            "source_expires_at": expires_at,
            "root": str(malware_root),
        },
    )
    repository.save("code_job", "active-job", {"project_id": "active-project", "status": "running"})
    repository.save(
        "project_malware_job",
        "active-malware-job",
        {"project_id": "malware-active-project", "status": "running"},
    )

    assert manager.cleanup_expired_sources() == 1
    assert not expired_root.exists()
    assert active_root.exists()
    assert malware_root.exists()
    assert repository.get("project", "expired-project")["source_status"] == "expired"
    assert repository.get("project", "active-project")["source_status"] == "available"
    assert repository.get("project", "malware-active-project")["source_status"] == "available"

    repository.save(
        "project",
        "invalid-expiry-project",
        {
            "project_id": "invalid-expiry-project",
            "kind": "upload",
            "source_status": "available",
            "source_expires_at": "not-a-timestamp",
            "root": str(projects.managed_upload_directory / "invalid-expiry"),
        },
    )
    assert manager.cleanup_expired_sources() == 0


def test_expired_source_deletion_failure_stays_retryable(
    repository, tmp_path: Path, monkeypatch
) -> None:
    projects = FakeProjects(tmp_path)
    manager = UploadSessionManager(repository, projects)  # type: ignore[arg-type]
    root = projects.managed_upload_directory / "retry"
    root.mkdir()
    repository.save(
        "project",
        "retry-project",
        {
            "project_id": "retry-project",
            "kind": "upload",
            "source_status": "available",
            "source_expires_at": (datetime.now(UTC) - timedelta(seconds=1)).isoformat(),
            "root": str(root),
        },
    )
    monkeypatch.setattr(
        "chinescan.core.upload_sessions.shutil.rmtree",
        lambda _path: (_ for _ in ()).throw(OSError("disk busy")),
    )

    assert manager.cleanup_expired_sources() == 0
    assert root.exists()
    assert repository.get("project", "retry-project")["source_status"] == "available"


def test_cleanup_cycle_logs_failures_and_retries(
    repository, tmp_path: Path, monkeypatch, caplog
) -> None:
    projects = FakeProjects(tmp_path)
    manager = UploadSessionManager(repository, projects)  # type: ignore[arg-type]
    calls = 0

    def flaky_cleanup() -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("synthetic-cleanup-secret")
        return 0

    monkeypatch.setattr(manager, "cleanup_stale", flaky_cleanup)
    with caplog.at_level(logging.WARNING, logger="chinescan.worker"):
        manager._run_cleanup_cycle()
        manager._run_cleanup_cycle()

    assert calls == 2
    assert "upload_cleanup_failed" in caplog.text
    assert "synthetic-cleanup-secret" not in caplog.text
