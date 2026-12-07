"""Authenticated local API for authorized single-handshake TLS analysis."""

# FastAPI dependency injection intentionally uses Depends in endpoint defaults.
# ruff: noqa: B008

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from chinescan.domain_assessment.authorization import (
    AuthorizationError,
    authorize_target,
    authorize_target_document,
)
from chinescan.ssl_analysis.service import SSLAnalysisError, SSLAnalyzerService


class SSLAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)
    operator: str | None = Field(default=None, max_length=100)
    assert_ownership: bool = False
    authorization_document: dict[str, object] | None = None


def create_ssl_analyzer_router(
    repository: Any,
    organization_service: Any,
    current_session: Any,
    require_csrf: Any,
) -> APIRouter:
    router = APIRouter(prefix="/api/ssl-analyzer", tags=["ssl-analyzer"])

    @router.post("/scans", status_code=201, dependencies=[Depends(require_csrf)])
    def create_scan(
        payload: SSLAnalysisRequest,
        session: Any = Depends(current_session),
    ) -> dict[str, object]:
        if not session.user_id or session.user_id != organization_service.operator_user_id:
            raise HTTPException(status_code=404, detail="Resource not found.")
        if payload.assert_ownership == (payload.authorization_document is not None):
            raise HTTPException(
                status_code=422,
                detail=(
                    "Provide exactly one explicit ownership assertion or authorization document."
                ),
            )
        try:
            grant = (
                authorize_target(
                    payload.hostname,
                    profile="light",
                    operator=payload.operator,
                    assert_ownership=True,
                    authorization_file=None,
                )
                if payload.assert_ownership
                else authorize_target_document(
                    payload.hostname,
                    profile="light",
                    document=payload.authorization_document or {},
                )
            )
            with repository.local_operator_context():
                result = SSLAnalyzerService(repository).analyze(
                    payload.hostname, grant, port=payload.port
                )
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except SSLAnalysisError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return result.summary()

    return router
