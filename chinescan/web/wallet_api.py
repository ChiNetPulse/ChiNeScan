"""Authenticated local API for on-demand wallet lookups and in-app watchlist."""

# FastAPI dependency injection intentionally uses Depends in endpoint defaults.
# ruff: noqa: B008

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from chinescan.wallet.providers.base import ProviderError, ProviderRateLimitError
from chinescan.wallet.service import WalletLookupService
from chinescan.wallet.watchlist import (
    WalletWatchStore,
    WatchlistDuplicateError,
    WatchlistLimitError,
    WatchlistNotFoundError,
)
from chinescan.web.rate_limit import InProcessRateLimiter


class WatchlistCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: str = Field(min_length=1, max_length=128)
    label: str = Field(default="", max_length=80)
    last_seen_tx_hash: str | None = Field(default=None, max_length=128)
    last_seen_timestamp: str | None = Field(default=None, max_length=40)


class WatchlistRenameRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(max_length=80)


def _client_ip(request: Request, *, trusted_proxy: bool) -> str:
    client_key = request.client.host if request.client else "unknown"
    if trusted_proxy:
        forwarded = request.headers.get("x-forwarded-for", "").split(",", 1)[0].strip()
        if forwarded:
            client_key = forwarded[:64]
    return client_key


def create_wallet_router(
    current_session: Any,
    rate_limiter: InProcessRateLimiter,
    *,
    require_csrf: Any = None,
    repository: Any = None,
    wallet_service: WalletLookupService | None = None,
    watch_store: WalletWatchStore | None = None,
    trusted_proxy: bool = False,
) -> APIRouter:
    router = APIRouter(prefix="/api/wallet", tags=["wallet"])
    service = wallet_service or WalletLookupService()
    store = watch_store or (WalletWatchStore(repository.engine) if repository is not None else None)
    csrf_deps = [Depends(require_csrf)] if require_csrf is not None else []

    def _require_store() -> WalletWatchStore:
        if store is None:
            raise HTTPException(status_code=503, detail="Watchlist storage is unavailable.")
        return store

    @router.get("/lookup")
    def lookup_wallet(
        request: Request,
        address: str = Query(..., min_length=1, max_length=128),
        chain: str | None = Query(default=None, max_length=32),
        page: int = Query(default=1, ge=1, le=1000),
        page_size: int = Query(default=25, ge=1, le=100),
        session: Any = Depends(current_session),
    ) -> dict[str, Any]:
        if not session.user_id:
            raise HTTPException(status_code=401, detail="Authentication required.")

        retry = rate_limiter.check(
            "wallet_lookup", _client_ip(request, trusted_proxy=trusted_proxy)
        )
        if retry:
            raise HTTPException(
                status_code=429,
                detail="Wallet lookup rate limit reached; retry shortly.",
                headers={"Retry-After": str(retry)},
            )

        try:
            result = service.lookup(address, chain=chain, page=page, page_size=page_size)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except ProviderRateLimitError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ProviderError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

        return result.model_dump(by_alias=True)

    @router.get("/watchlist")
    def list_watchlist(session: Any = Depends(current_session)) -> dict[str, Any]:
        if not session.user_id:
            raise HTTPException(status_code=401, detail="Authentication required.")
        entries = _require_store().list_entries(session.user_id)
        return {"items": [entry.model_dump() for entry in entries]}

    @router.post("/watchlist", status_code=201, dependencies=csrf_deps)
    def add_watchlist(
        payload: WatchlistCreateRequest,
        session: Any = Depends(current_session),
    ) -> dict[str, Any]:
        if not session.user_id:
            raise HTTPException(status_code=401, detail="Authentication required.")
        org_id = getattr(session, "organization_id", "") or ""
        try:
            entry = _require_store().add_entry(
                session.user_id,
                org_id,
                payload.address,
                label=payload.label,
                lookup_service=service,
                last_seen_tx_hash=payload.last_seen_tx_hash,
                last_seen_timestamp=payload.last_seen_timestamp,
            )
        except (WatchlistDuplicateError, WatchlistLimitError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return entry.model_dump()

    @router.patch("/watchlist/{watch_id}", dependencies=csrf_deps)
    def rename_watchlist(
        watch_id: str,
        payload: WatchlistRenameRequest,
        session: Any = Depends(current_session),
    ) -> dict[str, Any]:
        if not session.user_id:
            raise HTTPException(status_code=401, detail="Authentication required.")
        try:
            entry = _require_store().rename_entry(session.user_id, watch_id, payload.label)
        except WatchlistNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return entry.model_dump()

    @router.delete("/watchlist/{watch_id}", status_code=204, dependencies=csrf_deps)
    def delete_watchlist(
        watch_id: str,
        session: Any = Depends(current_session),
    ) -> None:
        if not session.user_id:
            raise HTTPException(status_code=401, detail="Authentication required.")
        try:
            _require_store().delete_entry(session.user_id, watch_id)
        except WatchlistNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.post("/watchlist/{watch_id}/check", dependencies=csrf_deps)
    def check_watchlist(
        request: Request,
        watch_id: str,
        session: Any = Depends(current_session),
    ) -> dict[str, Any]:
        if not session.user_id:
            raise HTTPException(status_code=401, detail="Authentication required.")
        retry = rate_limiter.check(
            "wallet_lookup", _client_ip(request, trusted_proxy=trusted_proxy)
        )
        if retry:
            raise HTTPException(
                status_code=429,
                detail="Wallet lookup rate limit reached; retry shortly.",
                headers={"Retry-After": str(retry)},
            )
        try:
            result = _require_store().check_entry(session.user_id, watch_id, service)
        except WatchlistNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ProviderRateLimitError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ProviderError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        return result.model_dump(by_alias=True)

    return router
