"""Typed SSL analyzer results."""

from __future__ import annotations

from datetime import datetime

from pydantic import Field

from chinescan.core.models.common import SchemaRecord
from chinescan.core.models.finding import Finding


class SSLAnalysisResult(SchemaRecord):
    scan_id: str
    target: str
    port: int
    authorization_id: str
    status: str
    certificate_expires_at: datetime | None = None
    issuer: str | None = None
    subject: str | None = None
    subject_alt_names: list[str] = Field(default_factory=list)
    protocol_version: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    chain_valid: bool
    chain_error: str | None = None
    findings: list[Finding] = Field(default_factory=list)

    def summary(self) -> dict[str, object]:
        return self.model_dump(mode="json")
