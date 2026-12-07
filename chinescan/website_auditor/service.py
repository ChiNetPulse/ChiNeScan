"""HTTP security-header checks for one explicitly authorized public hostname."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlsplit

from pydantic import Field

from chinescan.core.models.common import SchemaRecord
from chinescan.core.models.finding import Finding
from chinescan.core.storage.repository import Repository
from chinescan.domain_assessment.authorization import (
    AuthorizationError,
    AuthorizationGrant,
    normalize_hostname,
)
from chinescan.domain_assessment.probe import NetworkDomainProbe, ProbeResult, ProbeSettings
from chinescan.domain_assessment.service import DomainAssessmentService

WEBSITE_AUDITOR_SCANNER = "builtin-website-auditor"
DEFERRED_CHECKS = [
    "TLS redirect behavior",
    "Directory listing and exposed repository paths",
    "Application behavior and active vulnerability templates",
]


class WebsiteAuditResult(SchemaRecord):
    """Persisted, typed result from HTTP response-header checks."""

    scan_id: str
    target: str
    authorization_id: str
    status: str
    http_status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    deferred_checks: list[str] = Field(default_factory=lambda: list(DEFERRED_CHECKS))

    def summary(self) -> dict[str, object]:
        return self.model_dump(mode="json")


class WebsiteAuditService:
    """Run read-only HEAD checks after validating an exact-host authorization grant."""

    def __init__(
        self,
        repository: Repository,
        probe: NetworkDomainProbe | None = None,
    ) -> None:
        self.repository = repository
        self.probe = probe or NetworkDomainProbe(
            ProbeSettings(timeout_seconds=3.0, max_addresses=1)
        )

    def audit(self, target: str, grant: AuthorizationGrant) -> WebsiteAuditResult:
        hostname = normalize_website_target(target)
        now = datetime.now(UTC)
        if grant.target != hostname:
            raise AuthorizationError(
                "authorization scope must exactly match the requested hostname"
            )
        if grant.authorized_at.tzinfo is None or grant.authorized_at > now:
            raise AuthorizationError("authorization is outside its validity window")
        if grant.valid_until is not None and grant.valid_until <= now:
            raise AuthorizationError("authorization is outside its validity window")
        if grant.profile != "light":
            raise AuthorizationError("Website Auditor currently supports the light profile only")

        result = DomainAssessmentService(
            self.repository,
            self.probe,
            scan_options={"checks": "https_security_headers", "timeout_seconds": 3},
            scanner_name=WEBSITE_AUDITOR_SCANNER,
        ).assess(grant)
        probe: ProbeResult = result.probe
        typed_result = WebsiteAuditResult(
            scan_id=result.scan_id,
            target=hostname,
            authorization_id=result.authorization_id,
            status=result.status,
            http_status=probe.http_status,
            headers=probe.summary()["headers"],
            findings=list(result.findings),
        )
        self.repository.save(
            "website_audit_result", typed_result.scan_id, typed_result.model_dump(mode="json")
        )
        return typed_result


def normalize_website_target(value: str) -> str:
    """Accept a hostname or a root HTTP(S) URL and return its canonical hostname."""
    raw = value.strip()
    if not raw:
        raise AuthorizationError("target must be a hostname or root HTTP(S) URL")
    parsed = urlsplit(raw if "://" in raw else f"//{raw}")
    scheme = parsed.scheme.casefold()
    if scheme and scheme not in {"http", "https"}:
        raise AuthorizationError("target URL scheme must be HTTP or HTTPS")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise AuthorizationError("target URL cannot include credentials, a query, or a fragment")
    if parsed.path not in {"", "/"}:
        raise AuthorizationError("Website Auditor checks only the site root")
    try:
        port = parsed.port
    except ValueError as exc:
        raise AuthorizationError("target URL port is invalid") from exc
    if port is not None and port != (443 if scheme == "https" else 80):
        raise AuthorizationError("Website Auditor accepts only standard HTTP(S) ports")
    if not parsed.hostname:
        raise AuthorizationError("target must include a hostname")
    return normalize_hostname(parsed.hostname)
