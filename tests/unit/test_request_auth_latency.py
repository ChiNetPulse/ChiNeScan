from __future__ import annotations

import asyncio
import time
from pathlib import Path
from types import SimpleNamespace

from starlette.concurrency import run_in_threadpool

from chinescan.core.storage.sqlite import SQLiteRepository
from chinescan.web.auth import SessionStore
from chinescan.web.request_auth import RequestAuthorizationCache


def test_authorization_cache_expiry_and_invalidation() -> None:
    now = [100.0]
    cache = RequestAuthorizationCache(clock=lambda: now[0])
    session = SimpleNamespace(expires_at=time.time() + 60)
    key = ("hashed-token", "org-a", "member", "GET", False)
    cache.put(key, session, "org-a", "user-a")

    assert cache.get(key) is not None
    cache.invalidate_user("user-a")
    assert cache.get(key) is None

    cache.put(key, session, "org-a", "user-a")
    now[0] += cache.TTL_SECONDS
    assert cache.get(key) is None


def test_revoked_session_cannot_be_reloaded_from_session_cache(tmp_path: Path) -> None:
    repository = SQLiteRepository(tmp_path / "session-cache.sqlite3")
    store = SessionStore(engine=repository.engine)
    try:
        token, _session = store.create("user@example.test", "epoch", user_id="user-id")
        assert store.get(token) is not None
        store.revoke(token)
        assert store.get(token) is None
    finally:
        repository.close()


def test_concurrent_threadpool_requests_keep_identity_context_isolated(tmp_path: Path) -> None:
    repository = SQLiteRepository(tmp_path / "identity-context.sqlite3")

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

    try:
        first, second = asyncio.run(concurrent_requests())
        assert first == ("org-a", "user-a", True)
        assert second == ("org-b", "user-b", True)
        assert repository._current_organization_id() is None
        assert repository._organization_principal_id.get() is None
        assert repository._organization_write_access.get() is False
    finally:
        repository.close()
