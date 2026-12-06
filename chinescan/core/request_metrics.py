"""Context-local request timing counters shared by web and storage layers."""

from __future__ import annotations

import contextvars
import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class RequestMetrics:
    """Mutable counters shared with worker threads spawned for one request."""

    session_validation_ms: float = 0.0
    organization_authorization_ms: float = 0.0
    pool_checkout_ms: float = 0.0
    pool_checkouts: int = 0
    db_round_trips: int = 0
    db_query_ms: float = 0.0
    lock_wait_ms: float = 0.0
    route_handler_ms: float = 0.0
    auth_cache_hit: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(self, name: str, value: float | int) -> None:
        with self._lock:
            setattr(self, name, getattr(self, name) + value)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "session_validation_ms": round(self.session_validation_ms, 2),
                "organization_authorization_ms": round(self.organization_authorization_ms, 2),
                "pool_checkout_ms": round(self.pool_checkout_ms, 2),
                "pool_checkouts": self.pool_checkouts,
                "db_round_trips": self.db_round_trips,
                "db_query_ms": round(self.db_query_ms, 2),
                "lock_wait_ms": round(self.lock_wait_ms, 2),
                "route_handler_ms": round(self.route_handler_ms, 2),
                "auth_cache_hit": self.auth_cache_hit,
            }


_current: contextvars.ContextVar[RequestMetrics | None] = contextvars.ContextVar(
    "chinescan_request_metrics", default=None
)


def set_current_request_metrics(metrics: RequestMetrics | None) -> Any:
    return _current.set(metrics)


def reset_current_request_metrics(token: Any) -> None:
    _current.reset(token)


def current_request_metrics() -> RequestMetrics | None:
    return _current.get()


def record_db_round_trip(duration_seconds: float = 0.0) -> None:
    metrics = current_request_metrics()
    if metrics is not None:
        metrics.add("db_round_trips", 1)
        metrics.add("db_query_ms", duration_seconds * 1000)


def record_pool_checkout(duration_seconds: float) -> None:
    metrics = current_request_metrics()
    if metrics is not None:
        metrics.add("pool_checkouts", 1)
        metrics.add("pool_checkout_ms", duration_seconds * 1000)


def record_lock_wait(duration_seconds: float) -> None:
    metrics = current_request_metrics()
    if metrics is not None:
        metrics.add("lock_wait_ms", duration_seconds * 1000)
