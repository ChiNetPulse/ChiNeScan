"""Operator-configured projects and bounded local code assessment jobs."""

from __future__ import annotations

import logging
import threading
import uuid
from collections import deque
from collections.abc import Sequence
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from chinescan.core.errors import StorageError
from chinescan.core.orchestration.code_scan import BuiltinRuleScanner, CodeScanService, ScanBounds
from chinescan.core.projects import (
    ProjectError,
    ProjectFileRegistry,
)
from chinescan.core.projects import safe_project_tree as safe_project_tree
from chinescan.core.report_store import ReportStoreError, save_scan_report_payloads
from chinescan.core.reporting import load_scan_data_payloads
from chinescan.core.storage.sqlite import SQLiteRepository

TERMINAL = {"succeeded", "failed", "interrupted"}
logger = logging.getLogger("chinescan.code_jobs")
JobList = list[dict[str, Any]]

ProjectConfigurationError = ProjectError
ProjectRegistry = ProjectFileRegistry


class ProjectResolver(Protocol):
    def resolve(self, project_id: str) -> tuple[str, Path]: ...


def _transition(job: dict[str, Any], status: str) -> None:
    allowed = {
        "queued": {"running", "interrupted"},
        "running": {"succeeded", "failed", "interrupted"},
        "succeeded": set(),
        "failed": set(),
        "interrupted": set(),
    }
    previous = str(job.get("status"))
    if status not in allowed.get(previous, set()):
        raise ValueError("Invalid code job state transition.")
    job["status"] = status
    if status == "running":
        job["started_at"] = _now()
    if status in TERMINAL:
        job["finished_at"] = _now()


class CodeJobManager:
    def __init__(
        self,
        repository: SQLiteRepository,
        lock: AbstractContextManager[Any],
        registry: ProjectResolver,
        *,
        queue_limit: int = 4,
        reports_dir: Path | None = None,
        bounds: ScanBounds | None = None,
        execution_gate: threading.Semaphore | None = None,
    ) -> None:
        self.repository, self.lock, self.registry = repository, lock, registry
        self.queue_limit = queue_limit
        self.reports_dir = reports_dir
        self.bounds = bounds
        self.execution_gate = execution_gate or threading.Semaphore(1)
        self._condition = threading.Condition()
        self._queue: deque[tuple[str | None, str | None, str]] = deque()
        self._known_job_ids: set[str] = set()
        self._thread: threading.Thread | None = None
        self._stopping = False

    def start(self) -> None:
        try:
            user_id, organization_id = self.repository.capture_worker_identity()
            with self.repository.worker_identity_context(user_id, organization_id):
                self._recover_orphaned_jobs(self.repository.list_records("code_job"))
        except Exception:
            # Startup has no user authority in the normal app lifecycle; recover lazily per user.
            pass
        self._thread = threading.Thread(target=self._run, name="chinescan-code-jobs", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        with self._condition:
            self._stopping = True
            self._condition.notify_all()
        if self._thread:
            self._thread.join()

    def submit(self, project_id: str, *, usage_event_id: str | None = None) -> dict[str, Any]:
        user_id, organization_id = self.repository.capture_worker_identity()
        name, _root = self.registry.resolve(project_id)
        with self._condition, self.lock:
            jobs = self.repository.list_records("code_job")
            if any(
                job.get("project_id") == project_id and job.get("status") in {"queued", "running"}
                for job in jobs
            ):
                raise RuntimeError("duplicate")
            if len(self._queue) >= self.queue_limit:
                raise OverflowError
            now = _now()
            item: dict[str, Any] = {
                "job_id": str(uuid.uuid4()),
                "project_id": project_id,
                "project_name": name,
                "requesting_user_id": user_id,
                "requesting_organization_id": organization_id,
                "usage_event_id": usage_event_id,
                "status": "queued",
                "created_at": now,
                "started_at": None,
                "finished_at": None,
                "scan_id": None,
                "error": None,
            }
            self.repository.save("code_job", item["job_id"], item)
            self._queue.append((user_id, organization_id, item["job_id"]))
            self._known_job_ids.add(item["job_id"])
            self._condition.notify()
            return item

    def list(self, limit: int, offset: int) -> tuple[JobList, int]:
        with self.lock:
            jobs = self._recover_orphaned_jobs(self.repository.list_records("code_job"))
            jobs.sort(key=lambda x: x["created_at"], reverse=True)
        return jobs[offset : offset + limit], len(jobs)

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self.lock:
            item = self.repository.get("code_job", job_id)
            return self._recover_orphaned_job(item)

    def _recover_orphaned_jobs(self, jobs: Sequence[dict[str, Any]]) -> JobList:
        return [self._recover_orphaned_job(job) or job for job in jobs]

    def _recover_orphaned_job(self, job: dict[str, Any] | None) -> dict[str, Any] | None:
        if job is None or job.get("status") not in {"queued", "running"}:
            return job
        job_id = str(job.get("job_id", ""))
        if job_id in self._known_job_ids:
            return job
        raw_user_id = job.get("requesting_user_id")
        raw_organization_id = job.get("requesting_organization_id")
        user_id = raw_user_id.strip() if isinstance(raw_user_id, str) else ""
        organization_id = (
            raw_organization_id.strip() if isinstance(raw_organization_id, str) else ""
        )
        job.update(
            status="interrupted",
            finished_at=_now(),
            error="The job was not resumed because its worker identity was unavailable.",
        )
        if job_id and user_id and organization_id:
            try:
                current_user_id, current_organization_id = self.repository.capture_worker_identity()
                if (user_id, organization_id) != (current_user_id, current_organization_id):
                    return job
                with self.repository.worker_identity_context(user_id, organization_id):
                    self.repository.save("code_job", job_id, job)
                    usage_event_id = job.get("usage_event_id")
                    if isinstance(usage_event_id, str) and usage_event_id:
                        from chinescan.core.entitlements import finalize_usage

                        finalize_usage(
                            self.repository,
                            usage_event_id,
                            owner_user_id=user_id,
                            job_id=job_id,
                            did_work=bool(job.get("scan_id")),
                        )
            except StorageError:
                logger.info("code_job_recovery_identity_unavailable", extra={"job_id": job_id})
        return job

    def _run(self) -> None:
        while True:
            with self._condition:
                while not self._queue and not self._stopping:
                    self._condition.wait()
                if self._stopping:
                    return
                user_id, organization_id, job_id = self._queue.popleft()
            if not user_id or not organization_id:
                logger.error("code_job_missing_identity", extra={"job_id": job_id})
                continue
            try:
                with self.repository.worker_identity_context(user_id, organization_id):
                    self._run_job(job_id)
            except Exception:
                logger.exception("code_job_identity_rejected", extra={"job_id": job_id})

    def _run_job(self, job_id: str) -> None:
        job = self.get(job_id)
        if job is None:
            return
        user_id, organization_id = self.repository.capture_worker_identity()
        if (
            job.get("requesting_user_id") != user_id
            or job.get("requesting_organization_id") != organization_id
        ):
            logger.error("code_job_identity_mismatch", extra={"job_id": job_id})
            return
        acquired = False
        try:
            _name, root = self.registry.resolve(job["project_id"])
            if not safe_project_tree(root):
                raise ProjectError(
                    "unsafe_project_tree",
                    "Project contains a linked or unsafe path entry.",
                )
            self.execution_gate.acquire()
            acquired = True
            _transition(job, "running")
            self._save(job)
            result = CodeScanService(
                [BuiltinRuleScanner(self.bounds)],
                self.repository,
                repository_lock=self.lock,
                bounds=self.bounds,
                project_id=job["project_id"],
            ).scan(root)
            # Scan persistence must have completed before linking it to the job.
            report_payloads: tuple[dict[str, Any], dict[str, dict[str, Any]]] | None = None
            with self.lock:
                persisted = self.repository.get("scan", result.scan_id)
                project_record = self.repository.get("project", job["project_id"])
                if persisted is not None and project_record is not None:
                    refs = [result.scan_id, *project_record.get("last_scan_refs", [])]
                    project_record["last_scan_refs"] = list(dict.fromkeys(refs))[:10]
                    self.repository.save("project", job["project_id"], project_record)
                if persisted is not None and self.reports_dir is not None:
                    report_payloads = load_scan_data_payloads(self.repository, result.scan_id)
            if report_payloads is not None and self.reports_dir is not None:
                try:
                    paths = save_scan_report_payloads(
                        *report_payloads, self.reports_dir, scan_id=result.scan_id
                    )
                    job["reports"] = [str(path) for path in paths]
                except ReportStoreError:
                    job["warning"] = "Scan reports could not be saved."
            if persisted is None:
                raise RuntimeError("Scan result persistence did not complete.")
            _transition(job, "succeeded")
            job["scan_id"] = result.scan_id
            if result.coverage and any(
                gap.code.startswith("bound_") for gap in result.coverage.gaps
            ):
                job["warning"] = (
                    "Assessment is partial; files or folders were skipped at configured limits."
                )
        except Exception as exc:
            if job.get("status") not in TERMINAL:
                _transition(job, "failed")
            job["error"] = (
                str(exc)
                if isinstance(exc, ProjectError)
                else "Assessment failed; details were withheld."
            )
            logger.exception("code_assessment_failed", extra={"job_id": job.get("job_id")})
        finally:
            if acquired:
                self.execution_gate.release()
        self._save(job)
        usage_event_id = job.get("usage_event_id")
        if isinstance(usage_event_id, str) and usage_event_id:
            from chinescan.core.entitlements import finalize_usage

            try:
                finalize_usage(
                    self.repository,
                    usage_event_id,
                    owner_user_id=user_id,
                    job_id=job_id,
                    did_work=job.get("status") == "succeeded" or bool(job.get("scan_id")),
                )
            except Exception:
                logger.exception("code_job_usage_finalize_failed", extra={"job_id": job_id})

    def _save(self, item: dict[str, Any]) -> None:
        with self.lock:
            self.repository.save("code_job", item["job_id"], item)


def _now() -> str:
    return datetime.now(UTC).isoformat()
