import os
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from chinescan.core.models.common import Severity
from chinescan.domain_assessment.probe import NetworkDomainProbe, ProbeResult
from chinescan.web.app import create_app
from chinescan.web.auth import create_operator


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
            headers={"content-type": "text/html"},
            findings=(("DAS-HTTPS-001", "HTTPS response omits HSTS", "low", "HSTS is absent."),),
        )

    monkeypatch.setattr(NetworkDomainProbe, "assess", local_probe)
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
    assert scores["Website Auditor"]["checks_completed"] == 1
    assert scores["Website Auditor"]["score"] is not None
    assert scores["Website Auditor"]["score"] > 0
    assert scores["Code Assessment"]["checks_completed"] == 0
