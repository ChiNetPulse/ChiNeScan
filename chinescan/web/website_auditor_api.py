"""Authenticated local API for explicitly authorized HTTP header checks."""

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
from chinescan.website_auditor.service import WebsiteAuditService, normalize_website_target


class WebsiteAuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=2048)
    operator: str | None = Field(default=None, max_length=100)
    assert_ownership: bool = False
    authorization_document: dict[str, object] | None = None


def create_website_auditor_router(
    repository: Any,
    organization_service: Any,
    current_session: Any,
    require_csrf: Any,
) -> APIRouter:
    router = APIRouter(prefix="/api/website-auditor", tags=["website-auditor"])

    @router.post("/scans", status_code=201, dependencies=[Depends(require_csrf)])
    def create_scan(
        payload: WebsiteAuditRequest,
        session: Any = Depends(current_session),
    ) -> dict[str, object]:
        local_operator_id = organization_service.operator_user_id
        if not session.user_id or session.user_id != local_operator_id:
            raise HTTPException(status_code=404, detail="Resource not found.")
        if payload.assert_ownership == (payload.authorization_document is not None):
            raise HTTPException(
                status_code=422,
                detail=(
                    "Provide exactly one explicit ownership assertion or authorization document."
                ),
            )
        try:
            hostname = normalize_website_target(payload.target)
            grant = (
                authorize_target(
                    hostname,
                    profile="light",
                    operator=payload.operator,
                    assert_ownership=True,
                    authorization_file=None,
                )
                if payload.assert_ownership
                else authorize_target_document(
                    hostname,
                    profile="light",
                    document=payload.authorization_document or {},
                )
            )
            with repository.local_operator_context():
                result = WebsiteAuditService(repository).audit(payload.target, grant)
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except OSError:
            raise HTTPException(
                status_code=502, detail="Website assessment request failed."
            ) from None
        return result.summary()

    return router
