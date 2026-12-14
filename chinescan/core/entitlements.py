"""Database-backed plan checks and monthly usage reservations."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy import delete, func, select, text, update

from chinescan.core.storage.sqlite import (
    begin_immediate,
    records,
    usage_events,
    user_rate_limit_events,
    users,
)

_LOGGER = logging.getLogger("chinescan.retention")


class EntitlementError(ValueError):
    def __init__(self, code: str, message: str, *, status_code: int = 402) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


def current_usage_month() -> str:
    return datetime.now(UTC).strftime("%Y-%m")


def reserve_usage(
    repository: Any,
    user_id: str,
    module: str,
    *,
    scan_limit: int | None,
    concurrent_limit: int | None = None,
) -> str:
    """Reserve a monthly unit while serializing reservations on the user row."""
    month = current_usage_month()
    event_id = str(uuid4())
    with repository.engine.connect() as connection:
        begin_immediate(connection)
        try:
            account = connection.execute(
                select(users.c.id)
                .where(users.c.id == user_id, users.c.status == "active")
                .with_for_update()
            ).first()
            if account is None:
                raise EntitlementError(
                    "account_unavailable", "Account is unavailable.", status_code=403
                )
            base = select(usage_events.c.id).where(
                usage_events.c.owner_user_id == user_id,
                usage_events.c.module == module,
                usage_events.c.action == "scan",
                usage_events.c.month_utc == month,
                usage_events.c.outcome.in_(["reserved", "completed", "failed_work"]),
            )
            used = int(
                connection.execute(select(func.count()).select_from(base.subquery())).scalar_one()
            )
            if scan_limit is not None and used >= scan_limit:
                raise EntitlementError(
                    "monthly_scan_limit",
                    f"Monthly {module} scan limit reached ({scan_limit}); "
                    "resets at the next UTC month.",
                )
            if concurrent_limit is not None:
                active = int(
                    connection.execute(
                        select(func.count()).select_from(
                            base.where(usage_events.c.outcome == "reserved").subquery()
                        )
                    ).scalar_one()
                )
                if active >= concurrent_limit:
                    raise EntitlementError(
                        "concurrent_job_limit",
                        f"Concurrent {module} job limit reached ({concurrent_limit}); "
                        "retry when a job finishes.",
                        status_code=429,
                    )
            connection.execute(
                usage_events.insert().values(
                    id=event_id,
                    owner_user_id=user_id,
                    module=module,
                    month_utc=month,
                    job_id=None,
                    units=1,
                    outcome="reserved",
                    created_at=datetime.now(UTC).isoformat(timespec="microseconds"),
                    finalized_at=None,
                )
            )
            connection.commit()
            return event_id
        except Exception:
            connection.rollback()
            raise


def reserve_rate_limit(
    repository: Any,
    user_id: str,
    bucket: str,
    *,
    maximum: int,
    window_seconds: int,
) -> int | None:
    """Atomically reserve one per-user request slot across app workers."""
    if not bucket or len(bucket) > 80 or maximum < 1 or window_seconds < 1:
        raise ValueError("rate-limit settings are invalid")
    now = datetime.now(UTC)
    now_iso = now.isoformat(timespec="microseconds")
    cutoff = (now - timedelta(seconds=window_seconds)).isoformat(timespec="microseconds")
    with repository.engine.connect() as connection:
        begin_immediate(connection)
        try:
            active = connection.execute(
                select(users.c.id)
                .where(users.c.id == user_id, users.c.status == "active")
                .with_for_update()
            ).first()
            if active is None:
                raise EntitlementError(
                    "account_unavailable", "Account is unavailable.", status_code=403
                )
            connection.execute(
                delete(user_rate_limit_events).where(
                    user_rate_limit_events.c.owner_user_id == user_id,
                    user_rate_limit_events.c.created_at < cutoff,
                )
            )
            count = int(
                connection.execute(
                    select(func.count())
                    .select_from(user_rate_limit_events)
                    .where(
                        user_rate_limit_events.c.owner_user_id == user_id,
                        user_rate_limit_events.c.bucket == bucket,
                        user_rate_limit_events.c.created_at >= cutoff,
                    )
                ).scalar_one()
            )
            if count >= maximum:
                connection.rollback()
                return max(1, window_seconds)
            connection.execute(
                user_rate_limit_events.insert().values(
                    id=str(uuid4()),
                    owner_user_id=user_id,
                    bucket=bucket,
                    created_at=now_iso,
                )
            )
            connection.commit()
            return None
        except Exception:
            connection.rollback()
            raise


def finalize_usage(
    repository: Any,
    event_id: str,
    *,
    owner_user_id: str,
    job_id: str | None,
    did_work: bool,
) -> None:
    """Finalize a reservation; work-free failures are excluded from quota."""
    with repository.engine.begin() as connection:
        connection.execute(
            update(usage_events)
            .where(
                usage_events.c.id == event_id,
                usage_events.c.owner_user_id == owner_user_id,
                usage_events.c.outcome == "reserved",
            )
            .values(
                job_id=job_id,
                outcome="completed" if did_work else "failed_no_work",
                finalized_at=datetime.now(UTC).isoformat(timespec="microseconds"),
            )
        )


def reconcile_stale_usage_reservations(
    repository: Any,
    user_id: str,
    *,
    stale_after_seconds: int = 7_200,
    now: datetime | None = None,
    active_job_ids: set[str] | None = None,
) -> int:
    """Fail old reservations whose persisted async job is no longer active."""
    if stale_after_seconds < 1:
        raise ValueError("stale_after_seconds must be positive")
    current = (now or datetime.now(UTC)).astimezone(UTC)
    cutoff = (current - timedelta(seconds=stale_after_seconds)).isoformat(timespec="microseconds")
    with repository.engine.connect() as connection:
        begin_immediate(connection)
        try:
            stale = connection.execute(
                select(usage_events.c.id)
                .where(
                    usage_events.c.owner_user_id == user_id,
                    usage_events.c.outcome == "reserved",
                    usage_events.c.created_at <= cutoff,
                )
                .with_for_update()
            ).all()
            if not stale:
                connection.commit()
                return 0
            stale_ids = [str(row.id) for row in stale]
            active_query = select(
                records.c.payload["usage_event_id"].as_string().label("usage_event_id")
            ).where(
                records.c.record_type.in_(["code_job", "log_job", "chain_job", "malware_job"]),
                records.c.payload["usage_event_id"].as_string().in_(stale_ids),
                records.c.payload["status"].as_string().in_(["queued", "running"]),
            )
            if active_job_ids is not None:
                active_query = active_query.where(
                    records.c.payload["job_id"].as_string().in_(sorted(active_job_ids))
                )
            active = {
                str(row.usage_event_id)
                for row in connection.execute(active_query).all()
                if row.usage_event_id
            }
            orphaned = [event_id for event_id in stale_ids if event_id not in active]
            if orphaned:
                connection.execute(
                    update(usage_events)
                    .where(
                        usage_events.c.id.in_(orphaned),
                        usage_events.c.owner_user_id == user_id,
                        usage_events.c.outcome == "reserved",
                    )
                    .values(
                        outcome="failed_no_work",
                        finalized_at=current.isoformat(timespec="microseconds"),
                    )
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    if orphaned:
        _LOGGER.info(
            "stale_usage_reservations_reconciled",
            extra={
                "owner_user_id": user_id,
                "reservation_count": len(orphaned),
                "reservation_ids": orphaned,
            },
        )
    return len(orphaned)


def usage_summary(repository: Any, user_id: str, *, month: str | None = None) -> dict[str, Any]:
    selected_month = month or current_usage_month()
    with repository.engine.connect() as connection:
        rows = connection.execute(
            select(usage_events.c.module, usage_events.c.outcome, func.sum(usage_events.c.units))
            .where(
                usage_events.c.owner_user_id == user_id,
                usage_events.c.month_utc == selected_month,
            )
            .group_by(usage_events.c.module, usage_events.c.outcome)
        ).all()
    by_module: dict[str, dict[str, int]] = {}
    for module, outcome, units in rows:
        values = by_module.setdefault(str(module), {"used": 0, "active": 0})
        amount = int(units or 0)
        if outcome in {"reserved", "completed", "failed_work"}:
            values["used"] += amount
        if outcome == "reserved":
            values["active"] += amount
    return {"month_utc": selected_month, "modules": by_module}


def run_free_code_retention(
    repository: Any,
    user_id: str,
    project_service: Any,
    *,
    retention_days: int,
    dry_run: bool,
) -> dict[str, Any]:
    """Preview or remove expired records created during a user's free-plan period."""
    if retention_days < 1:
        raise ValueError("retention_days must be positive")
    with repository.engine.connect() as connection:
        account = connection.execute(
            select(users.c.status, users.c.platform_role, users.c.plan).where(users.c.id == user_id)
        ).first()
        if (
            account is None
            or account.status != "active"
            or account.platform_role != "user"
            or account.plan != "free"
        ):
            return {"deleted_count": 0, "candidate_count": 0, "record_ids": []}
        cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).isoformat(
            timespec="microseconds"
        )
        owner_rows = connection.execute(
            text(
                "SELECT record_type, record_id FROM record_ownership "
                "WHERE owner_user_id = :user_id AND created_under_plan = 'free' "
                "AND created_at <= :cutoff"
            ),
            {"user_id": user_id, "cutoff": cutoff},
        ).all()
    allowed_types = {"project", "scan", "finding", "code_job"}
    candidates = {
        (str(row.record_type), str(row.record_id))
        for row in owner_rows
        if str(row.record_type) in allowed_types
    }
    if not candidates:
        return {"deleted_count": 0, "candidate_count": 0, "record_ids": []}
    snapshots = {
        (kind, str(item.get(key))): item
        for kind, key in (
            ("project", "project_id"),
            ("scan", "scan_id"),
            ("finding", "finding_id"),
            ("code_job", "job_id"),
        )
        for item in repository.list_records(kind)
    }
    projects = {
        record_id: snapshots[("project", record_id)]
        for kind, record_id in candidates
        if kind == "project" and ("project", record_id) in snapshots
    }
    for project_id, project in projects.items():
        eligible_related = {
            (kind, record_id)
            for kind, record_id in candidates
            if snapshots.get((kind, record_id), {}).get("project_id") == project_id
        }
        retained_related = any(
            item.get("project_id") == project_id and (kind, record_id) not in eligible_related
            for (kind, record_id), item in snapshots.items()
            if kind in {"scan", "finding", "code_job"}
        )
        if retained_related:
            candidates.discard(("project", project_id))
            continue
        if (
            project.get("kind") in {"upload", "github"}
            and project.get("configured_by")
            in {
                "ui",
                "dashboard",
            }
            and not dry_run
        ):
            project_service.remove(project_id, str(project.get("name", "")))
    record_ids = [f"{kind}:{record_id}" for kind, record_id in sorted(candidates)]
    if not dry_run:
        for kind, record_id in sorted(candidates):
            if (kind, record_id) in snapshots:
                repository.delete(kind, record_id)
    _LOGGER.info(
        "free_code_retention_completed",
        extra={
            "owner_user_id": user_id,
            "retention_days": retention_days,
            "dry_run": dry_run,
            "candidate_count": len(record_ids),
            "deleted_count": 0 if dry_run else len(record_ids),
            "record_ids": record_ids,
        },
    )
    return {
        "deleted_count": 0 if dry_run else len(record_ids),
        "candidate_count": len(record_ids),
        "record_ids": record_ids,
    }
