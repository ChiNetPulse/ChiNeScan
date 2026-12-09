from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from chinescan.core.accounts import create_operator
from chinescan.core.config.settings import NmapIntegrationSettings, Settings
from chinescan.domain_assessment.probe import NetworkDomainProbe, ProbeResult
from chinescan.integrations.nmap.executor import NmapExecutor
from chinescan.integrations.nmap.models import NmapHost, NmapPort, NmapScanResult
from chinescan.ssl_analysis.service import SSLAnalyzerService
from chinescan.web.app import create_app


def _authenticated_owner_client(tmp_path: Path, monkeypatch, *, enable_nmap: bool = False):
    database = tmp_path / "owner-routes.sqlite3"
    credentials = tmp_path / "private" / "operator.json"
    create_operator(credentials, "owner@example.test", "safe local password")
    monkeypatch.setenv("CHINESCAN_OPERATOR_CREDENTIAL_FILE", str(credentials))
    settings = Settings(
        database_path=database,
        reports_dir=tmp_path / "reports",
        allowed_roots=[tmp_path],
        integrations={"nmap": NmapIntegrationSettings(enabled=enable_nmap)},
    )
    setup = create_app(database, credentials, settings=settings, serve_frontend=False)
    setup.state.repository.close()
    application = create_app(database, credentials, settings=settings, serve_frontend=False)
    client = TestClient(application, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    origin = {"Origin": "http://127.0.0.1"}
    login = client.post(
        "/api/auth/login",
        json={"email": "owner@example.test", "password": "safe local password"},
        headers=origin,
    )
    assert login.status_code == 200, login.text
    csrf_headers = {**origin, "X-CSRF-Token": login.json()["csrf_token"]}
    return application, client, csrf_headers


def test_owner_fallback_resolves_personal_org_without_header(tmp_path: Path, monkeypatch) -> None:
    application, client, _headers = _authenticated_owner_client(tmp_path, monkeypatch)
    try:
        me = client.get("/api/auth/me")
        assert me.status_code == 200, me.text
        user_id = me.json()["id"]
        auth = application.state.organization_service.request_authorization(user_id, None)
        assert auth is not None
        assert auth["organization_id"] is not None
        assert auth["organization_id"] == auth["personal_organization_id"]
        assert auth["membership_role"] == "owner"
    finally:
        application.state.repository.close()


def test_authenticated_owner_can_access_all_module_routes_without_org_or_engagement_headers(
    tmp_path: Path, monkeypatch
) -> None:
    application, client, csrf_headers = _authenticated_owner_client(
        tmp_path, monkeypatch, enable_nmap=True
    )
    try:
        assert "X-ChiNeScan-Organization-Id" not in csrf_headers

        # Overview, dashboard scores, alerts
        assert client.get("/api/overview").status_code == 200
        assert client.get("/api/dashboard/scores").status_code == 200
        assert client.get("/api/alerts").status_code == 200

        # Scans, findings
        assert client.get("/api/scans").status_code == 200
        assert client.get("/api/findings").status_code == 200

        # Code Assessment
        assert client.get("/api/modules").status_code == 200
        assert client.get("/api/code/projects").status_code == 200
        assert client.get("/api/code/jobs").status_code == 200

        # Log analysis
        assert client.get("/api/log/sources").status_code == 200
        assert client.get("/api/log/sources/status").status_code == 200
        assert client.get("/api/log/jobs").status_code == 200

        # Malware triage
        assert client.get("/api/malware/capability").status_code == 200
        assert client.get("/api/malware/host-hint").status_code == 200
        assert client.get("/api/malware/jobs").status_code == 200

        # Website Auditor (creates a persisted scan too)
        monkeypatch.setattr(
            NetworkDomainProbe,
            "assess",
            lambda _probe, _hostname, _profile: ProbeResult(
                addresses=("93.184.216.34",),
                http_status=200,
                headers={"content-type": "text/html"},
                findings=(),
            ),
        )
        monkeypatch.setattr(
            NetworkDomainProbe,
            "probe_http_redirect",
            lambda *_args: {"status": "not assessed", "reason": "mocked"},
        )
        monkeypatch.setattr(
            NetworkDomainProbe,
            "fetch_text_resource",
            lambda _self, _hostname, _path: {"status": "missing", "http_status": 404},
        )
        website_resp = client.post(
            "/api/website-auditor/scans",
            json={
                "target": "https://example.com/",
                "operator": "owner@example.test",
                "assert_ownership": True,
            },
            headers=csrf_headers,
        )
        assert website_resp.status_code == 201, website_resp.text
        scan_id = website_resp.json()["scan_id"]

        # Cases (list and create against the persisted scan)
        assert client.get("/api/cases").status_code == 200
        case_resp = client.post(
            "/api/cases",
            json={
                "scan_id": scan_id,
                "title": "Owner case without org header",
                "description": "Created using personal-org fallback.",
                "severity": "low",
            },
            headers=csrf_headers,
        )
        assert case_resp.status_code == 201, case_resp.text

        # SSL Analyzer
        monkeypatch.setattr(
            SSLAnalyzerService,
            "analyze",
            lambda _self, hostname, _grant, port=443: SimpleNamespace(
                summary=lambda: {
                    "scan_id": "ssl-scan-1",
                    "hostname": hostname,
                    "port": port,
                    "status": "complete",
                    "findings": [],
                }
            ),
        )
        ssl_resp = client.post(
            "/api/ssl-analyzer/scans",
            json={
                "hostname": "example.com",
                "port": 443,
                "operator": "owner@example.test",
                "assert_ownership": True,
            },
            headers=csrf_headers,
        )
        assert ssl_resp.status_code == 201, ssl_resp.text

        # Network Scanner
        assert client.get("/api/integrations/nmap/status").status_code == 200
        profiles_resp = client.get("/api/nmap/profiles")
        assert profiles_resp.status_code == 200, profiles_resp.text
        assert profiles_resp.json()["profiles"]

        monkeypatch.setattr(
            NmapExecutor,
            "run",
            lambda _self, target, profile="host_discovery", ports=(): NmapScanResult(
                profile=profile,
                target=str(target),
                nmap_version="7.95",
                hosts=(
                    NmapHost(
                        address="93.184.216.34",
                        address_type="ipv4",
                        status="up",
                        ports=(NmapPort(port=443, protocol="tcp", state="open", service="https"),),
                    ),
                ),
                host_count=1,
                port_count=1,
                finished_at=datetime.now(UTC).isoformat(),
            ),
        )
        nmap_resp = client.post(
            "/api/nmap/scans",
            json={
                "target": "93.184.216.34",
                "profile": "host_discovery",
                "ports": [],
                "authorization_confirmed": True,
            },
            headers=csrf_headers,
        )
        assert nmap_resp.status_code == 201, nmap_resp.text
        assert nmap_resp.json()["result"]["host_count"] == 1

        # On-chain tracing (offline imported trace)
        assert client.get("/api/chain/chains").status_code == 200
        assert client.get("/api/chain/jobs").status_code == 200
        chain_resp = client.post(
            "/api/chain/jobs",
            json={
                "address": "0x000000000000000000000000000000000000dEaD",
                "chain": "ethereum",
                "depth": 1,
                "min_amount": "0",
                "allow_network": False,
                "import_format": "json",
                "import_text": json.dumps([]),
            },
            headers=csrf_headers,
        )
        assert chain_resp.status_code == 202, chain_resp.text
    finally:
        application.state.repository.close()
