"""Authenticated local API for on-demand EVM wallet lookups."""

# FastAPI dependency injection intentionally uses Depends in endpoint defaults.
# ruff: noqa: B008

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from chinescan.wallet.providers.base import ProviderError, ProviderRateLimitError
from chinescan.wallet.service import WalletLookupService
from chinescan.web.rate_limit import InProcessRateLimiter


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
    wallet_service: WalletLookupService | None = None,
    trusted_proxy: bool = False,
) -> APIRouter:
    router = APIRouter(prefix="/api/wallet", tags=["wallet"])
    service = wallet_service or WalletLookupService()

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

    return router
