"""Persisted, disk-backed browser folder upload sessions."""

from __future__ import annotations

import base64
import binascii
import logging
import os
import shutil
import stat
import threading
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any, cast
from uuid import UUID, uuid4

from chinescan.core.projects import (
    ProjectError,
    ProjectService,
    _has_link_component,
    safe_project_tree,
)
from chinescan.core.storage.sqlite import SQLiteRepository

MAX_FILES = 2_000
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 25 * 1024 * 1024
SESSION_TTL_SECONDS = 60 * 60
STAGING_SWEEP_MARGIN_SECONDS = 60 * 60
_LOGGER = logging.getLogger("chinescan.worker")


class UploadSessionError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _stamp() -> str:
    return datetime.now(UTC).isoformat()


class UploadSessionManager:
    def __init__(
        self,
        repository: SQLiteRepository,
        project_service: ProjectService,
        snapshot_cleanup: Callable[[], int] | None = None,
        *,
        max_files: int = MAX_FILES,
        max_total_bytes: int = MAX_TOTAL_BYTES,
    ) -> None:
        self.repository = repository
        self.projects = project_service
        self.snapshot_cleanup = snapshot_cleanup
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        root = project_service.managed_upload_directory
        if root is None:
            raise UploadSessionError(
                "upload_unavailable", "Managed folder uploads are unavailable."
            )
        self.root = root / ".staging"
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._cleanup_scopes: deque[tuple[str | None, str | None]] = deque()
        self._queued_cleanup_scopes: set[tuple[str, str]] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._cleanup_expired_staging_directories()
        self._thread = threading.Thread(
            target=self._run, name="chinescan-upload-cleanup", daemon=True
        )
        self._thread.start()

    def _cleanup_expired_staging_directories(self) -> int:
        """Remove only old, manager-named staging directories without database access."""
        removed = 0
        root = self.root.resolve(strict=False)
        cutoff = datetime.now(UTC).timestamp() - SESSION_TTL_SECONDS - STAGING_SWEEP_MARGIN_SECONDS
        try:
            entries = list(os.scandir(root))
        except OSError:
            return removed
        for entry in entries:
            try:
                identifier = UUID(entry.name)
                if str(identifier) != entry.name:
                    continue
                metadata = entry.stat(follow_symlinks=False)
            except (ValueError, OSError):
                continue
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_mtime > cutoff:
                continue
            candidate = Path(entry.path)
            try:
                if candidate.parent.resolve(strict=False) != root:
                    continue
                shutil.rmtree(candidate)
            except OSError:
                _LOGGER.warning("upload_staging_cleanup_failed", extra={"operation": "remove"})
                continue
            removed += 1
        return removed

    def stop(self) -> None:
        self._stop.set()
        with self._condition:
            self._condition.notify_all()
        if self._thread:
            self._thread.join(timeout=2)

    def _run(self) -> None:
        while not self._stop.is_set():
            with self._condition:
                if not self._cleanup_scopes and not self._stop.is_set():
                    self._condition.wait(timeout=300)
                if self._stop.is_set():
                    return
                user_id, organization_id = (
                    self._cleanup_scopes.popleft() if self._cleanup_scopes else (None, None)
                )
            if not user_id or not organization_id:
                continue
            try:
                with self.repository.worker_identity_context(user_id, organization_id):
                    self._run_cleanup_cycle()
            except Exception:
                _LOGGER.warning("upload_cleanup_failed", extra={"operation": "identity_rejected"})
            finally:
                with self._condition:
                    self._queued_cleanup_scopes.discard((user_id, organization_id))

    def _schedule_cleanup_for_current_user(self) -> tuple[str, str]:
        user_id, organization_id = self.repository.capture_worker_identity()
        scope = (user_id, organization_id)
        with self._condition:
            if scope not in self._queued_cleanup_scopes:
                self._queued_cleanup_scopes.add(scope)
                self._cleanup_scopes.append(scope)
                self._condition.notify()
        return scope

    def _run_cleanup_cycle(self) -> None:
        operations: list[tuple[str, Callable[[], object]]] = [
            ("stale_sessions", self.cleanup_stale),
            ("expired_sources", self.cleanup_expired_sources),
        ]
        if self.snapshot_cleanup is not None:
            operations.append(("source_snapshots", self.snapshot_cleanup))
        for operation, cleanup in operations:
            try:
                cleanup()
            except Exception:
                _LOGGER.warning("upload_cleanup_failed", extra={"operation": operation})

    def create(
        self, name: str, expected_file_count: int, expected_total_bytes: int
    ) -> dict[str, Any]:
        user_id, organization_id = self.repository.capture_worker_identity()
        if not 1 <= expected_file_count <= self.max_files:
            raise UploadSessionError("too_many_files", "Folder file count exceeds its limit.")
        if not 0 <= expected_total_bytes <= self.max_total_bytes:
            raise UploadSessionError("upload_too_large", "Folder size exceeds its limit.")
        if shutil.disk_usage(self.root).free < expected_total_bytes + 8 * 1024 * 1024:
            raise UploadSessionError(
                "insufficient_disk", "There is not enough local storage for this upload."
            )
        upload_id = str(uuid4())
        directory = self.root / upload_id
        directory.mkdir(parents=True, exist_ok=False)
        record = {
            "upload_id": upload_id,
            "requesting_user_id": user_id,
            "requesting_organization_id": organization_id,
            "name": name,
            "expected_file_count": expected_file_count,
            "expected_total_bytes": expected_total_bytes,
            "received_file_count": 0,
            "received_total_bytes": 0,
            "batches": [],
            "status": "open",
            "staging_directory": str(directory),
            "created_at": _stamp(),
            "expires_at": (datetime.now(UTC) + timedelta(seconds=SESSION_TTL_SECONDS)).isoformat(),
        }
        self.repository.save("upload_session", upload_id, record)
        self._schedule_cleanup_for_current_user()
        return {
            "upload_id": upload_id,
            "expires_at": record["expires_at"],
            "batch_limit_bytes": 3_500_000,
        }

    def _get(self, upload_id: str) -> dict[str, Any]:
        record = self.repository.get("upload_session", upload_id)
        if not record:
            raise UploadSessionError(
                "session_not_found", "The upload session is no longer available."
            )
        if record.get("status") == "completed":
            return record
        if datetime.fromisoformat(str(record["expires_at"])) <= datetime.now(UTC):
            self._remove(record)
            raise UploadSessionError(
                "session_expired", "The upload session expired; start the folder upload again."
            )
        return record

    @staticmethod
    def _path(value: str) -> PurePosixPath:
        if "\x00" in value or "\\" in value or value.startswith("/"):
            raise UploadSessionError("invalid_path", "Uploaded file path is invalid.")
        path = PurePosixPath(value)
        if not path.parts or any(part in {"", ".", ".."} for part in path.parts):
            raise UploadSessionError("invalid_path", "Uploaded file path is invalid.")
        return path

    def put_batch(self, upload_id: str, index: int, files: list[dict[str, str]]) -> dict[str, Any]:
        self._schedule_cleanup_for_current_user()
        if index < 0:
            raise UploadSessionError("invalid_batch", "Batch index must be non-negative.")
        with self._lock:
            record = self._get(upload_id)
            if record.get("status") == "completed":
                return record
            if len(files) > self.max_files:
                raise UploadSessionError("too_many_files", "The upload contains too many files.")
            batch_dir = Path(str(record["staging_directory"])) / f"batch-{index:06d}"
            if batch_dir.exists():
                shutil.rmtree(batch_dir)
            batch_dir.mkdir(parents=True, exist_ok=False)
            seen: set[str] = set()
            count = total = 0
            try:
                for item in files:
                    path = self._path(str(item.get("path", "")))
                    key = path.as_posix().casefold()
                    if key in seen:
                        raise UploadSessionError(
                            "duplicate_path", "The upload contains a duplicate file path."
                        )
                    seen.add(key)
                    try:
                        content = base64.b64decode(
                            str(item.get("content_base64", "")), validate=True
                        )
                    except (binascii.Error, ValueError) as exc:
                        raise UploadSessionError(
                            "invalid_encoding", "Uploaded file encoding is invalid."
                        ) from exc
                    if len(content) > MAX_FILE_BYTES:
                        raise UploadSessionError(
                            "file_too_large", "Individual uploaded files cannot exceed 2 MiB."
                        )
                    count += 1
                    total += len(content)
                    target = (batch_dir / Path(*path.parts)).resolve(strict=False)
                    target.relative_to(batch_dir.resolve())
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(content)
                old = {int(x) for x in record.get("batches", []) if str(x).isdigit()}
                old_dir = Path(str(record["staging_directory"]))
                counts = [
                    self._batch_stats(old_dir / f"batch-{int(x):06d}")
                    for x in old
                    if int(x) != index
                ]
                received_count = count + sum(x[0] for x in counts)
                received_total = total + sum(x[1] for x in counts)
                if received_count > int(record["expected_file_count"]) or received_total > min(
                    self.max_total_bytes, int(record["expected_total_bytes"])
                ):
                    raise UploadSessionError(
                        "upload_too_large", "The upload exceeds the approved folder limits."
                    )
                record.update(
                    {
                        "received_file_count": received_count,
                        "received_total_bytes": received_total,
                        "batches": sorted(old | {index}),
                    }
                )
                self.repository.save("upload_session", upload_id, record)
                return {
                    "upload_id": upload_id,
                    "batch": index,
                    "received_file_count": received_count,
                    "received_total_bytes": received_total,
                }
            except Exception:
                shutil.rmtree(batch_dir, ignore_errors=True)
                raise

    @staticmethod
    def _batch_stats(directory: Path) -> tuple[int, int]:
        count = total = 0
        if not directory.exists():
            return count, total
        for path in directory.rglob("*"):
            if path.is_file():
                count += 1
                total += path.stat().st_size
        return count, total

    def complete(self, upload_id: str) -> dict[str, Any]:
        self._schedule_cleanup_for_current_user()
        with self._lock:
            record = self._get(upload_id)
            if record.get("status") == "completed":
                return cast(dict[str, Any], record["project"])
            if int(record.get("received_file_count", 0)) != int(record["expected_file_count"]):
                raise UploadSessionError(
                    "batches_missing", "Upload all folder batches before completing the import."
                )
            if int(record.get("received_total_bytes", 0)) != int(record["expected_total_bytes"]):
                raise UploadSessionError(
                    "totals_mismatch",
                    "The uploaded folder totals do not match the approved summary.",
                )
            files: list[tuple[str, bytes]] = []
            paths: set[str] = set()
            staging = Path(str(record["staging_directory"]))
            for number in record.get("batches", []):
                base = staging / f"batch-{int(number):06d}"
                for path in base.rglob("*"):
                    if path.is_file():
                        relative = path.relative_to(base).as_posix()
                        key = relative.casefold()
                        if key in paths:
                            raise UploadSessionError(
                                "duplicate_path", "The upload contains a duplicate file path."
                            )
                        paths.add(key)
                        files.append((relative, path.read_bytes()))
            try:
                project = self.projects.register_uploaded_folder(str(record["name"]), files)
            except ProjectError as exc:
                raise UploadSessionError(exc.code, str(exc)) from exc
            record.update({"status": "completed", "project": project, "completed_at": _stamp()})
            self.repository.save("upload_session", upload_id, record)
            shutil.rmtree(staging, ignore_errors=True)
            return project

    def cancel(self, upload_id: str) -> None:
        self._schedule_cleanup_for_current_user()
        with self._lock:
            record = self.repository.get("upload_session", upload_id)
            if record:
                self._remove(record)

    def cleanup_stale(self) -> int:
        removed = 0
        with self._lock:
            for record in self.repository.list_records("upload_session"):
                if record.get("status") != "open":
                    continue
                try:
                    expired = datetime.fromisoformat(str(record["expires_at"])) <= datetime.now(UTC)
                except (KeyError, ValueError, TypeError):
                    expired = True
                if expired:
                    self._remove(record)
                    removed += 1
        return removed

    def cleanup_expired_sources(self) -> int:
        removed = 0
        now = datetime.now(UTC)
        active = self._active_project_ids()
        candidates = []
        for item in self.repository.list_records("project"):
            if item.get("kind") not in {"upload", "github"} or item.get("source_status") not in {
                "available",
                "cleaning",
            }:
                continue
            try:
                expires_at = datetime.fromisoformat(str(item.get("source_expires_at")))
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=UTC)
                expired = expires_at <= now
            except (TypeError, ValueError):
                continue
            if expired and str(item.get("project_id")) not in active:
                candidates.append(item)

        # Keep each maintenance pass bounded, even when a deployment has accumulated
        # many old projects while the service was offline.
        for item in candidates[:25]:
            project_id = str(item.get("project_id", ""))
            if not project_id:
                continue
            item["source_status"] = "cleaning"
            self.repository.save("project", project_id, item)
            # Closing the race with a job submitted just before the cleaning state
            # became visible: resolvers reject new jobs once this state is persisted.
            if project_id in self._active_project_ids():
                item["source_status"] = "available"
                self.repository.save("project", project_id, item)
                continue

            root = Path(str(item.get("root", ""))).absolute()
            managed = (
                self.projects.managed_upload_directory
                if item.get("kind") == "upload"
                else self.projects.managed_import_directory
            )
            if managed is None:
                item["source_status"] = "available"
                self.repository.save("project", project_id, item)
                continue
            managed = managed.resolve(strict=False)
            if (
                root == managed
                or managed not in root.parents
                or root.parent != managed
                or _has_link_component(root)
            ):
                item["source_status"] = "available"
                self.repository.save("project", project_id, item)
                _LOGGER.warning(
                    "project_source_cleanup_failed", extra={"operation": "path_validation"}
                )
                continue

            try:
                if root.exists():
                    if not safe_project_tree(root):
                        raise OSError("unsafe project tree")
                    shutil.rmtree(root)
            except OSError:
                item["source_status"] = "available"
                self.repository.save("project", project_id, item)
                _LOGGER.warning(
                    "project_source_cleanup_failed", extra={"operation": "remove_source"}
                )
                continue
            item["source_status"] = "expired"
            self.repository.save("project", str(item["project_id"]), item)
            removed += 1
        return removed

    def _active_project_ids(self) -> set[str]:
        active_types = ("code_job", "log_job", "project_malware_job")
        return {
            str(job.get("project_id"))
            for record_type in active_types
            for job in self.repository.list_records(record_type)
            if job.get("status") in {"queued", "running"} and job.get("project_id")
        }

    def _remove(self, record: dict[str, Any]) -> None:
        directory = Path(str(record.get("staging_directory", ""))).resolve(strict=False)
        root = self.root.resolve(strict=False)
        if directory != root and root not in directory.parents:
            return
        shutil.rmtree(directory, ignore_errors=True)
        self.repository.delete("upload_session", str(record.get("upload_id", "")))
