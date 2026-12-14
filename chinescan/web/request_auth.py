"""Short-lived, process-local cache for already validated request authorization."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CachedAuthorization:
    session: Any
    organization_id: str | None
    user_id: str
    expires_at: float
    platform_role: str = "user"
    plan: str = "free"


class RequestAuthorizationCache:
    """Cache auth decisions for at most 30 seconds; never stores raw session tokens."""

    TTL_SECONDS = 30.0
    MAX_ENTRIES = 4096

    def __init__(self, *, clock: Any = time.monotonic) -> None:
        self._clock = clock
        self._entries: dict[tuple[str, str, str, str, bool], CachedAuthorization] = {}
        self._lock = threading.RLock()

    def get(self, key: tuple[str, str, str, str, bool]) -> CachedAuthorization | None:
        now = self._clock()
        with self._lock:
            value = self._entries.get(key)
            if value is None:
                return None
            if value.expires_at <= now or value.session.expires_at <= time.time():
                self._entries.pop(key, None)
                return None
            return value

    def put(
        self,
        key: tuple[str, str, str, str, bool],
        session: Any,
        organization_id: str | None,
        user_id: str,
        platform_role: str = "user",
        plan: str = "free",
    ) -> None:
        now = self._clock()
        with self._lock:
            if len(self._entries) >= self.MAX_ENTRIES:
                expired = [name for name, item in self._entries.items() if item.expires_at <= now]
                for name in expired:
                    self._entries.pop(name, None)
                if len(self._entries) >= self.MAX_ENTRIES:
                    self._entries.pop(next(iter(self._entries)))
            self._entries[key] = CachedAuthorization(
                session=session,
                organization_id=organization_id,
                user_id=user_id,
                expires_at=now + self.TTL_SECONDS,
                platform_role=platform_role,
                plan=plan,
            )

    def invalidate_token_hash(self, token_hash: str) -> None:
        with self._lock:
            for key in [item for item in self._entries if item[0] == token_hash]:
                self._entries.pop(key, None)

    def invalidate_user(self, user_id: str) -> None:
        with self._lock:
            for key, item in list(self._entries.items()):
                if item.user_id == user_id:
                    self._entries.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
