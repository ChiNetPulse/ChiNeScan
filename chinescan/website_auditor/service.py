"""HTTP security-header checks for one explicitly authorized public hostname."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from pydantic import Field

from chinescan.core.models.common import FindingCategory, SchemaRecord, Severity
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
    "Authenticated application behavior assessment",
    "Active vulnerability templates and directory enumeration",
]


class WebsiteAuditResult(SchemaRecord):
    """Persisted, typed result from HTTP response-header checks."""

    scan_id: str
    target: str
    authorization_id: str
    status: str
    http_status: int | None = None
    https_reachable: bool = False
    https_failure_reason: str | None = None
    https_banner: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    deferred_checks: list[str] = Field(default_factory=lambda: list(DEFERRED_CHECKS))
    redirect_chain: list[dict[str, object]] = Field(default_factory=list)
    cookies: list[dict[str, object]] = Field(default_factory=list)
    checks: dict[str, dict[str, str]] = Field(default_factory=dict)
    http_redirect: dict[str, object] = Field(default_factory=dict)
    hsts_policy: dict[str, object] = Field(default_factory=dict)
    robots_txt: dict[str, object] = Field(default_factory=dict)
    security_txt: dict[str, object] = Field(default_factory=dict)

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
            ProbeSettings(timeout_seconds=3.0, max_addresses=2)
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
        http_redirect = (
            self.probe.probe_http_redirect(hostname, probe.addresses[0])
            if probe.addresses
            else {"status": "not assessed", "reason": "No public HTTPS address was available."}
        )
        https_reachable = probe.https_reachable and not probe.scanner_refused
        failure_reason = probe.https_failure_reason or (probe.errors[0] if probe.errors else None)
        if probe.scanner_refused and failure_reason is None:
            failure_reason = "The site refused or challenged the scanner (HTTP response)"
        check_reason = (
            failure_reason
            if probe.scanner_refused
            else f"The HTTPS request to the site did not complete ({failure_reason}), "
            "so security headers could not be evaluated."
            if failure_reason
            else "Evaluated on the final HTTPS response."
        )
        https_banner = (
            "HTTPS could not be reached from the scanner. Header checks were not assessed. "
            "This is not a finding about the site. "
            f"Reason: {failure_reason}."
            if not https_reachable and not probe.scanner_refused and failure_reason
            else None
        )
        if https_banner:
            scan_record = self.repository.get("scan", result.scan_id)
            if scan_record is not None:
                scan_options = scan_record.get("scan_options")
                if isinstance(scan_options, dict):
                    scan_record["scan_options"] = {
                        **scan_options,
                        "website_https_banner": https_banner,
                    }
                    self.repository.save("scan", result.scan_id, scan_record)
        hsts_policy = parse_hsts_policy(
            probe.headers.get("strict-transport-security", "") if https_reachable else ""
        )
        cookies = [dict(cookie) for cookie in probe.cookies]
        robots_resource: dict[str, object] = (
            self.probe.fetch_text_resource(hostname, "/robots.txt")
            if https_reachable
            else {
                "status": "not assessed",
                "reason": failure_reason or "HTTPS response unavailable.",
            }
        )
        robots_summary, robots_findings = parse_robots_resource(robots_resource)
        security_resource: dict[str, object] = (
            self.probe.fetch_text_resource(hostname, "/.well-known/security.txt")
            if https_reachable
            else {
                "status": "not assessed",
                "reason": failure_reason or "HTTPS response unavailable.",
            }
        )
        security_cookies = _cookie_dicts(security_resource)
        if security_resource.get("status") == "missing":
            security_resource = self.probe.fetch_text_resource(hostname, "/security.txt")
            security_resource["cookies"] = [
                *security_cookies,
                *_cookie_dicts(security_resource),
            ]
        security_summary, security_findings = parse_security_resource(security_resource)
        cookies.extend(_cookie_dicts(robots_resource))
        cookies.extend(_cookie_dicts(security_resource))
        cookie_findings = [
            _cookie_finding(hostname, cookie) for cookie in cookies if cookie.get("missing_flags")
        ]
        typed_result = WebsiteAuditResult(
            scan_id=result.scan_id,
            target=hostname,
            authorization_id=result.authorization_id,
            status=result.status,
            http_status=probe.http_status,
            https_reachable=https_reachable,
            https_failure_reason=failure_reason,
            https_banner=https_banner,
            headers=probe.summary()["headers"] if https_reachable else {},
            findings=[*result.findings, *cookie_findings, *robots_findings, *security_findings],
            cookies=cookies,
            redirect_chain=list(probe.redirect_chain),
            http_redirect=http_redirect,
            hsts_policy=hsts_policy,
            robots_txt=robots_summary,
            security_txt=security_summary,
            checks={
                "redirects": {
                    "status": (
                        "not assessed"
                        if not https_reachable
                        else "passed"
                        if probe.redirect_chain and not probe.errors
                        else "failed"
                    ),
                    "reason": check_reason if not https_reachable else "; ".join(probe.errors),
                },
                "hsts": {
                    "status": (
                        "not assessed"
                        if not https_reachable
                        else "passed"
                        if hsts_policy.get("adequate")
                        else "failed"
                    ),
                    "reason": check_reason
                    if not https_reachable
                    else (
                        "Evaluated on the final HTTPS response; one year is the adequacy threshold."
                    ),
                },
                "http_to_https": {
                    "status": str(http_redirect.get("status", "not assessed")),
                    "reason": str(http_redirect.get("reason", "")),
                },
                "csp": {
                    "status": (
                        "not assessed"
                        if not https_reachable
                        else "failed"
                        if "content-security-policy" not in probe.headers
                        or any(f[0] == "DAS-HTTPS-004" for f in probe.findings)
                        else "passed with notes"
                        if any(f[0] == "DAS-HTTPS-007" for f in probe.findings)
                        else "passed"
                    ),
                    "reason": check_reason,
                },
                "x_content_type_options": {
                    "status": "not assessed"
                    if not https_reachable
                    else "passed"
                    if "x-content-type-options" in probe.headers
                    else "failed",
                    "reason": check_reason,
                },
                "referrer_policy": {
                    "status": "not assessed"
                    if not https_reachable
                    else "passed"
                    if "referrer-policy" in probe.headers
                    else "failed",
                    "reason": check_reason,
                },
                "frame_protection": {
                    "status": (
                        "not assessed"
                        if not https_reachable
                        else "passed"
                        if "x-frame-options" in probe.headers
                        or "frame-ancestors"
                        in probe.headers.get("content-security-policy", "").casefold()
                        else "failed"
                    ),
                    "reason": check_reason,
                },
                "cookies": {
                    "status": (
                        "failed"
                        if cookie_findings
                        else "not assessed"
                        if not https_reachable and not cookies
                        else "passed"
                    ),
                    "reason": (
                        "One or more cookies are missing Secure, HttpOnly, or SameSite."
                        if cookie_findings
                        else check_reason
                        if not https_reachable and not cookies
                        else "Cookie values are never included in this result."
                        if cookies
                        else "None set on the requests made (site root only)."
                    ),
                },
                "robots_txt": {
                    "status": str(robots_summary.get("check_status", "not assessed")),
                    "reason": str(robots_summary.get("reason", "")),
                },
                "security_txt": {
                    "status": str(security_summary.get("check_status", "not assessed")),
                    "reason": str(security_summary.get("reason", "")),
                },
            },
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


def parse_hsts_policy(value: str) -> dict[str, object]:
    """Return HSTS directives without implying that preload registration occurred."""
    directives: dict[str, str | bool] = {}
    for part in value.split(";"):
        name, separator, raw_value = part.strip().partition("=")
        if not name:
            continue
        directives[name.casefold()] = raw_value.strip().strip('"') if separator else True
    try:
        max_age = int(str(directives.get("max-age", "")))
    except ValueError:
        max_age = None
    return {
        "present": bool(value.strip()),
        "max_age": max_age,
        "max_age_adequate": max_age is not None and max_age >= 31_536_000,
        "include_subdomains": bool(directives.get("includesubdomains")),
        "preload": bool(directives.get("preload")),
        "adequate": max_age is not None and max_age >= 31_536_000,
    }


def _cookie_dicts(resource: Mapping[str, object]) -> list[dict[str, object]]:
    raw = resource.get("cookies")
    if not isinstance(raw, (list, tuple)):
        return []
    return [dict(cookie) for cookie in raw if isinstance(cookie, dict)]


def _cookie_finding(hostname: str, cookie: dict[str, object]) -> Finding:
    raw_missing = cookie.get("missing_flags")
    missing = [str(flag) for flag in raw_missing] if isinstance(raw_missing, (list, tuple)) else []
    name = str(cookie.get("name", "unnamed"))
    rule_id = "DAS-COOKIE-001"
    fingerprint = hashlib.sha256(f"{hostname}|{name}|{','.join(missing)}".encode()).hexdigest()
    return Finding(
        finding_id=str(uuid5(NAMESPACE_URL, fingerprint)),
        title=f"Cookie {name} is missing security attributes",
        description=(
            f"The cookie is missing: {', '.join(missing)}. Cookie values were not retained."
        ),
        severity=Severity.LOW,
        fingerprint=fingerprint,
        category=FindingCategory.WEB,
        scanner=WEBSITE_AUDITOR_SCANNER,
        rule_id=rule_id,
        location=f"https://{hostname}/",
        tags=["authorized-domain-assessment", "cookie-attributes"],
    )


def parse_robots_resource(
    resource: dict[str, object],
) -> tuple[dict[str, object], list[Finding]]:
    status = resource.get("status")
    if status != "found":
        check_status = (
            "skipped-with-reason" if status == "missing" else str(status or "not assessed")
        )
        return (
            {
                "present": False,
                "check_status": check_status,
                "reason": str(resource.get("reason") or "robots.txt was not found."),
                "sitemaps": [],
                "sensitive_disallows": [],
            },
            [],
        )
    body = str(resource.get("body", ""))[:65_536]
    sitemaps: list[str] = []
    sensitive: list[str] = []
    for line in body.splitlines():
        name, separator, value = line.partition(":")
        if not separator:
            continue
        value = value.strip()
        if name.strip().casefold() == "sitemap" and value:
            sitemaps.append(value[:500])
        if (
            name.strip().casefold() == "disallow"
            and value
            and any(
                token in value.casefold()
                for token in ("admin", "backup", ".git", "config", "private", "wp-")
            )
        ):
            sensitive.append(value[:300])
    findings = [
        _info_finding(
            "DAS-ROBOTS-001",
            f"robots.txt disallows a potentially sensitive path: {path}",
            f"Disallow path {path} is an informational exposure clue only.",
        )
        for path in sensitive
    ]
    return (
        {
            "present": True,
            "check_status": "passed",
            "reason": (
                "robots.txt was fetched with the 64 KiB response cap. "
                "Paths are informational clues only."
            ),
            "truncated": bool(resource.get("truncated")),
            "sitemaps": list(dict.fromkeys(sitemaps)),
            "sensitive_disallows": list(dict.fromkeys(sensitive)),
            "redirect_chain": resource.get("redirect_chain", []),
        },
        findings,
    )


def parse_security_resource(
    resource: dict[str, object], *, now: datetime | None = None
) -> tuple[dict[str, object], list[Finding]]:
    status = resource.get("status")
    if status != "found":
        missing = status == "missing"
        summary = {
            "present": False,
            "check_status": "skipped-with-reason" if missing else str(status or "not assessed"),
            "reason": (
                "security.txt was not found; this is informational."
                if missing
                else str(resource.get("reason", ""))
            ),
            "contacts": [],
            "expires": None,
            "expired": False,
        }
        findings = (
            [
                _info_finding(
                    "DAS-SECURITYTXT-001",
                    "security.txt is not present",
                    "No security.txt file was found at the standard locations.",
                )
            ]
            if missing
            else []
        )
        return summary, findings
    body = str(resource.get("body", ""))[:65_536]
    fields: dict[str, list[str]] = {"contact": [], "expires": []}
    for line in body.splitlines():
        name, separator, value = line.partition(":")
        if separator and name.strip().casefold() in fields and value.strip():
            fields[name.strip().casefold()].append(value.strip()[:500])
    contacts = fields["contact"]
    expires = fields["expires"][0] if fields["expires"] else None
    expired = False
    if expires:
        try:
            try:
                expiry = datetime.fromisoformat(expires.replace("Z", "+00:00"))
            except ValueError:
                expiry = parsedate_to_datetime(expires)
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            expired = expiry <= (now or datetime.now(UTC))
        except (TypeError, ValueError, OverflowError):
            expired = True
    findings = []
    if not contacts:
        findings.append(
            _info_finding(
                "DAS-SECURITYTXT-002",
                "security.txt is missing Contact",
                "The security.txt file does not contain a Contact field.",
            )
        )
    if expired:
        findings.append(
            _info_finding(
                "DAS-SECURITYTXT-003",
                "security.txt Expires value is expired or invalid",
                f"The listed Expires value is {expires}.",
            )
        )
    failed = not contacts or expired
    return (
        {
            "present": True,
            "check_status": "failed" if failed else "passed",
            "reason": (
                "Contact and Expires were checked."
                if not failed
                else "Review the Contact and Expires findings."
            ),
            "truncated": bool(resource.get("truncated")),
            "contacts": contacts,
            "expires": expires,
            "expired": expired,
            "redirect_chain": resource.get("redirect_chain", []),
        },
        findings,
    )


def _info_finding(rule_id: str, title: str, description: str) -> Finding:
    fingerprint = hashlib.sha256(f"{rule_id}|{title}".encode()).hexdigest()
    return Finding(
        finding_id=str(uuid5(NAMESPACE_URL, fingerprint)),
        title=title,
        description=description,
        severity=Severity.INFO,
        fingerprint=fingerprint,
        category=FindingCategory.WEB,
        scanner=WEBSITE_AUDITOR_SCANNER,
        rule_id=rule_id,
        tags=["authorized-domain-assessment", "informational"],
    )
