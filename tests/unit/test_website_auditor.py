import os
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from chinescan.core.models.common import Severity
from chinescan.core.storage.sqlite import SQLiteRepository
from chinescan.domain_assessment.authorization import AuthorizationGrant
from chinescan.domain_assessment.probe import NetworkDomainProbe, ProbeResult
from chinescan.web.app import create_app
from chinescan.web.auth import create_operator
from chinescan.website_auditor.service import (
    WebsiteAuditService,
    parse_hsts_policy,
    parse_robots_resource,
    parse_security_resource,
)


def _client(tmp_path):
    database = tmp_path / "website.sqlite3"
    credentials = tmp_path / "private" / "operator.json"
    create_operator(credentials, "website@example.test", "safe local password")
    os.environ["CHINESCAN_OPERATOR_CREDENTIAL_FILE"] = str(credentials)
    setup = create_app(database, credentials, serve_frontend=False)
    setup.state.repository.close()
    application = create_app(database, credentials, serve_frontend=False)
    return application, TestClient(
        application, base_url="http://127.0.0.1", client=("127.0.0.1", 50000)
    )


def _headers(client):
    login = client.post(
        "/api/auth/login",
        json={"email": "website@example.test", "password": "safe local password"},
        headers={"Origin": str(client.base_url).rstrip("/")},
    )
    assert login.status_code == 200
    return {
        "Origin": str(client.base_url).rstrip("/"),
        "X-CSRF-Token": login.json()["csrf_token"],
    }


def _authorization(target="example.com"):
    now = datetime.now(UTC)
    return {
        "target": target,
        "granted_by": "local test owner",
        "valid_from": (now - timedelta(minutes=1)).isoformat(),
        "valid_until": (now + timedelta(minutes=5)).isoformat(),
        "profile": "light",
    }


def test_website_auditor_requires_authentication_csrf_and_matching_authorization(
    tmp_path, monkeypatch
):
    _app, client = _client(tmp_path)
    payload = {"target": "https://example.com/", "authorization_document": _authorization()}
    origin = {"Origin": str(client.base_url).rstrip("/")}
    assert (
        client.post("/api/website-auditor/scans", json=payload, headers=origin).status_code == 401
    )
    headers = _headers(client)
    assert (
        client.post(
            "/api/website-auditor/scans", json=payload, headers={"Origin": headers["Origin"]}
        ).status_code
        == 403
    )

    monkeypatch.setattr(
        NetworkDomainProbe,
        "assess",
        lambda *_args: (_ for _ in ()).throw(AssertionError("probe ran without matching scope")),
    )
    mismatch = payload | {"authorization_document": _authorization("other.example")}
    response = client.post("/api/website-auditor/scans", json=mismatch, headers=headers)
    assert response.status_code == 403
    missing = client.post(
        "/api/website-auditor/scans",
        json={"target": "https://example.com/"},
        headers=headers,
    )
    assert missing.status_code == 422


def test_website_auditor_persists_findings_and_scores_after_authorized_probe(tmp_path, monkeypatch):
    application, client = _client(tmp_path)
    headers = _headers(client)
    observed_authorization = []

    def local_probe(_probe, hostname: str, profile: str) -> ProbeResult:
        assert hostname == "example.com" and profile == "light"
        repository = application.state.repository
        observed_authorization.extend(
            repository.list_record_types(["authorization_record"])["authorization_record"]
        )
        return ProbeResult(
            addresses=("93.184.216.34",),
            http_status=200,
            https_reachable=True,
            headers={"content-type": "text/html"},
            redirect_chain=({"url": "https://example.com/", "status": 200},),
            findings=(("DAS-HTTPS-001", "HTTPS response omits HSTS", "low", "HSTS is absent."),),
        )

    monkeypatch.setattr(NetworkDomainProbe, "assess", local_probe)
    monkeypatch.setattr(
        NetworkDomainProbe,
        "probe_http_redirect",
        lambda *_args: {"status": "not assessed", "reason": "mocked HTTP result"},
    )
    monkeypatch.setattr(
        NetworkDomainProbe,
        "fetch_text_resource",
        lambda _self, _hostname, _path: {"status": "missing", "http_status": 404},
    )
    response = client.post(
        "/api/website-auditor/scans",
        json={"target": "https://example.com/", "authorization_document": _authorization()},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    result = response.json()
    assert result["status"] == "complete"
    assert result["findings"][0]["severity"] == Severity.LOW.value
    assert observed_authorization and observed_authorization[0]["target"] == "example.com"
    with application.state.repository.local_operator_context():
        assert application.state.repository.get("website_audit_result", result["scan_id"])
        assert application.state.repository.get("scan", result["scan_id"])
        assert application.state.repository.get("finding", result["findings"][0]["finding_id"])
    scores = {item["module"]: item for item in client.get("/api/dashboard/scores").json()}
    assert scores["Website Auditor"]["checks_completed"] == sum(
        check["status"] in {"passed", "passed with notes", "failed"}
        for check in result["checks"].values()
    )
    assert scores["Website Auditor"]["score"] is not None
    assert scores["Website Auditor"]["score"] > 0
    website_score = scores["Website Auditor"]
    assert any(
        item["severity"] == "low" and item["penalty"] > 0 for item in website_score["findings"]
    )
    assert all(
        item["penalty"] == 0 for item in website_score["findings"] if item["severity"] == "info"
    )
    assert website_score["score_ledger_total"] == website_score["score"]
    assert scores["Code Assessment"]["checks_completed"] == 0


def test_https_unavailable_only_assesses_http_redirect_and_exports_safe_banner(
    tmp_path, monkeypatch
):
    application, client = _client(tmp_path)
    headers = _headers(client)

    def failed_https(_probe, _hostname: str, _profile: str) -> ProbeResult:
        return ProbeResult(
            addresses=("93.184.216.34",),
            errors=("connection refused",),
            https_failure_reason="connection refused",
        )

    monkeypatch.setattr(NetworkDomainProbe, "assess", failed_https)
    monkeypatch.setattr(
        NetworkDomainProbe,
        "probe_http_redirect",
        lambda *_args: {
            "status": "passed",
            "http_status": 301,
            "location": "https://example.com/",
            "redirects_to_https": True,
        },
    )
    monkeypatch.setattr(
        NetworkDomainProbe,
        "fetch_text_resource",
        lambda *_args: pytest.fail("HTTPS resources must not be requested after HTTPS failure"),
    )
    response = client.post(
        "/api/website-auditor/scans",
        json={"target": "https://example.com/", "authorization_document": _authorization()},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    result = response.json()
    expected_banner = (
        "HTTPS could not be reached from the scanner. Header checks were not assessed. "
        "This is not a finding about the site. Reason: connection refused."
    )
    assert result["https_reachable"] is False
    assert result["https_failure_reason"] == "connection refused"
    assert result["https_banner"] == expected_banner
    assert result["http_redirect"]["status"] == "passed"
    for name in (
        "redirects",
        "hsts",
        "csp",
        "x_content_type_options",
        "referrer_policy",
        "frame_protection",
        "robots_txt",
        "security_txt",
        "cookies",
    ):
        assert result["checks"][name]["status"] == "not assessed"
        assert result["checks"][name]["reason"] in {
            "The HTTPS request to the site did not complete (connection refused), "
            "so security headers could not be evaluated.",
            "connection refused",
        }
    assert result["findings"] == []
    json_report = client.get(f"/api/scans/{result['scan_id']}/report/json")
    markdown_report = client.get(f"/api/scans/{result['scan_id']}/report/markdown")
    assert json_report.status_code == markdown_report.status_code == 200
    assert json_report.json()["https_banner"] == expected_banner
    assert expected_banner in markdown_report.text
    scores = {item["module"]: item for item in client.get("/api/dashboard/scores").json()}
    assert scores["Website Auditor"]["checks_completed"] == 1
    assert scores["Website Auditor"]["checks_not_assessed"] == 9


def test_https_403_is_refused_or_challenged_not_a_header_finding(tmp_path, monkeypatch):
    application, client = _client(tmp_path)
    headers = _headers(client)
    monkeypatch.setattr(
        NetworkDomainProbe,
        "assess",
        lambda *_args: ProbeResult(
            addresses=("93.184.216.34",),
            http_status=403,
            headers={"strict-transport-security": "max-age=31536000"},
            errors=(),
            scanner_refused=True,
            https_failure_reason="The site refused or challenged the scanner (HTTP 403)",
        ),
    )
    monkeypatch.setattr(
        NetworkDomainProbe,
        "probe_http_redirect",
        lambda *_args: {"status": "not assessed", "reason": "connection refused"},
    )
    monkeypatch.setattr(
        NetworkDomainProbe,
        "fetch_text_resource",
        lambda *_args: pytest.fail("Resources must not be requested after a scanner challenge"),
    )
    response = client.post(
        "/api/website-auditor/scans",
        json={"target": "https://example.com/", "authorization_document": _authorization()},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    result = response.json()
    expected = "The site refused or challenged the scanner (HTTP 403)"
    assert result["checks"]["hsts"] == {"status": "not assessed", "reason": expected}
    assert result["https_banner"] is None
    assert result["headers"] == {}
    assert result["findings"] == []


def test_hsts_policy_reports_adequacy_and_informational_directives():
    policy = parse_hsts_policy("max-age=31536000; includeSubDomains; preload")
    assert policy["adequate"] is True
    assert policy["max_age_adequate"] is True
    assert policy["include_subdomains"] is True
    assert policy["preload"] is True
    assert parse_hsts_policy("max-age=300")["adequate"] is False


def test_security_txt_expiry_and_missing_contact_are_reported():
    now = datetime(2026, 12, 7, tzinfo=UTC)
    expired, findings = parse_security_resource(
        {
            "status": "found",
            "body": (
                "Contact: mailto:security@example.test\nExpires: Wed, 01 Jan 2025 00:00:00 GMT"
            ),
        },
        now=now,
    )
    assert expired["expired"] is True
    assert expired["check_status"] == "failed"
    assert any(item.rule_id == "DAS-SECURITYTXT-003" for item in findings)
    missing_contact, findings = parse_security_resource(
        {"status": "found", "body": "Expires: Wed, 01 Jan 2027 00:00:00 GMT"}, now=now
    )
    assert missing_contact["check_status"] == "failed"
    assert any(item.rule_id == "DAS-SECURITYTXT-002" for item in findings)
    iso_expired, findings = parse_security_resource(
        {
            "status": "found",
            "body": "Contact: mailto:security@example.test\nExpires: 2026-01-01T00:00:00Z",
        },
        now=now,
    )
    assert iso_expired["expired"] is True
    assert any(item.rule_id == "DAS-SECURITYTXT-003" for item in findings)
    absent, findings = parse_security_resource({"status": "missing", "http_status": 404}, now=now)
    assert absent["check_status"] == "skipped-with-reason"
    assert findings[0].severity.value == "info"


def test_robots_parser_lists_sitemaps_and_sensitive_disallow_as_info():
    summary, findings = parse_robots_resource(
        {
            "status": "found",
            "body": (
                "Sitemap: https://example.test/map.xml\n"
                "Disallow: /admin-backup/\n"
                "Disallow: /public/"
            ),
        }
    )
    assert summary["sitemaps"] == ["https://example.test/map.xml"]
    assert summary["sensitive_disallows"] == ["/admin-backup/"]
    assert len(findings) == 1 and findings[0].severity.value == "info"


def test_website_auditor_csp_notes_and_empty_cookies_status(tmp_path, authorize_local_repository):
    repository = SQLiteRepository(tmp_path / "auditor_polish.sqlite3")
    authorize_local_repository(repository)
    now = datetime.now(UTC)
    grant = AuthorizationGrant(
        target="example.test",
        method="document",
        operator="analyst",
        authorized_at=now - timedelta(minutes=1),
        valid_until=now + timedelta(minutes=5),
        profile="light",
    )

    class NotesProbe:
        def __init__(self):
            self.https_reachable = True
            self.http_status = 200
            self.headers = {
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": (
                    "default-src 'none'; script-src 'nonce-abc123' 'wasm-unsafe-eval'; "
                    "style-src-attr 'unsafe-hashes' 'sha256-xyz='; "
                    "connect-src https://*.supabase.co"
                ),
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "x-frame-options": "DENY",
            }
            self.redirect_chain = [{"url": "https://example.test/", "status": 200, "headers": {}}]
            self.cookies = []
            self.errors = []
            self.findings = (
                (
                    "DAS-HTTPS-007",
                    "Content-Security-Policy includes informational source tokens",
                    "info",
                    "Informational CSP sources observed: 'wasm-unsafe-eval' (script-src), "
                    "https://*.supabase.co (connect-src).",
                ),
            )

        def assess(self, hostname: str, _profile: str) -> ProbeResult:
            return ProbeResult(
                addresses=("93.184.216.34",),
                http_status=self.http_status,
                https_reachable=True,
                headers=self.headers,
                findings=self.findings,
                redirect_chain=tuple(self.redirect_chain),
                cookies=(),
            )

        def summary(self):
            return {"headers": dict(self.headers)}

        def probe_http_redirect(self, _hostname: str, _address: str):
            return {"status": "passed", "http_status": 301, "redirects_to_https": True}

        def fetch_text_resource(self, _hostname: str, _path: str):
            return {"status": "missing", "http_status": 404, "cookies": []}

    service = WebsiteAuditService(repository, probe=NotesProbe())
    result = service.audit("https://example.test/", grant)
    assert result.checks["csp"]["status"] == "passed with notes"
    assert result.checks["cookies"]["status"] == "passed"
    assert (
        "none set on the requests made (site root only)"
        in result.checks["cookies"]["reason"].casefold()
    )

    class FailedRootProbe(NotesProbe):
        def __init__(self):
            super().__init__()
            self.http_status = None
            self.errors = ["HTTPS posture request failed"]

        def assess(self, hostname: str, _profile: str) -> ProbeResult:
            return ProbeResult(
                addresses=("93.184.216.34",),
                http_status=None,
                headers={},
                errors=("HTTPS posture request failed",),
                https_failure_reason="connection refused",
            )

    failed_service = WebsiteAuditService(repository, probe=FailedRootProbe())
    failed_result = failed_service.audit("https://example.test/", grant)
    assert failed_result.checks["cookies"]["status"] == "not assessed"
    repository.close()
