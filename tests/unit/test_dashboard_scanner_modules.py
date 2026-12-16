from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

from chinescan.core.dashboard_alerts import DashboardAlerts
from chinescan.core.dashboard_intelligence import DashboardIntelligence
from chinescan.core.execution_adapters import ExecutionContext, GovernedNucleiAdapter
from chinescan.core.storage.sqlite import SQLiteRepository
from chinescan.integrations.nuclei.models import NucleiScanResult


def _persist_scan(repository, scan_id: str, scanner: str) -> None:
    repository.save(
        "scan",
        scan_id,
        {
            "scan_id": scan_id,
            "scanner": scanner,
            "status": "complete",
            "started_at": datetime.now(UTC).isoformat(),
            "finished_at": datetime.now(UTC).isoformat(),
        },
    )


def test_nmap_scans_are_scored_under_network_scanner(tmp_path, authorize_local_repository):
    repository = SQLiteRepository(tmp_path / "nmap-scores.sqlite3")
    authorize_local_repository(repository)
    _persist_scan(repository, "nmap-bare", "nmap")
    _persist_scan(repository, "nmap-versioned", "nmap:7.98")

    scores = {
        item["module"]: item
        for item in DashboardIntelligence(repository, DashboardAlerts(repository)).score_modules()
    }

    assert scores["Network Scanner"]["checks_completed"] == 2
    assert scores["Code Assessment"]["checks_completed"] == 0
    repository.close()


def test_nuclei_scans_are_scored_under_website_auditor(tmp_path, authorize_local_repository):
    repository = SQLiteRepository(tmp_path / "nuclei-scores.sqlite3")
    authorize_local_repository(repository)
    _persist_scan(repository, "nuclei-bare", "nuclei")
    _persist_scan(repository, "nuclei-versioned", "nuclei:3.4")

    scores = {
        item["module"]: item
        for item in DashboardIntelligence(repository, DashboardAlerts(repository)).score_modules()
    }

    assert scores["Website Auditor"]["checks_completed"] == 2
    assert scores["Code Assessment"]["checks_completed"] == 0
    repository.close()


def test_info_findings_cost_zero_through_shared_score_path(tmp_path, authorize_local_repository):
    repository = SQLiteRepository(tmp_path / "info-score.sqlite3")
    authorize_local_repository(repository)
    _persist_scan(repository, "website-info-scan", "website-auditor")
    repository.save(
        "finding",
        "website-info",
        {
            "finding_id": "website-info",
            "title": "Synthetic informational note",
            "description": "Synthetic test input.",
            "severity": "info",
            "fingerprint": "synthetic-info-fingerprint",
            "scanner": "website-auditor",
            "rule_id": "DAS-INFO-SYNTHETIC",
            "confidence": "possible",
            "created_at": datetime.now(UTC).isoformat(),
        },
    )
    score = {
        item["module"]: item
        for item in DashboardIntelligence(repository, DashboardAlerts(repository)).score_modules()
    }["Website Auditor"]

    assert score["score"] == 100
    assert score["findings"][0]["finding_id"] == "website-info"
    assert score["findings"][0]["penalty"] == 0
    assert "Informational" in score["findings"][0]["excluded_reason"]
    assert score["score_ledger_total"] == score["score"]
    repository.close()


def test_low_risk_code_assessment_findings_do_not_reduce_score(
    tmp_path, authorize_local_repository
):
    repository = SQLiteRepository(tmp_path / "low-risk-score.sqlite3")
    authorize_local_repository(repository)
    repository.save(
        "scan",
        "code-scan-low-risk",
        {
            "scan_id": "code-scan-low-risk",
            "scanner": "code-assessment",
            "status": "complete",
            "code_assessment": {"files_scanned": 1},
            "coverage": {"not_assessed": []},
            "started_at": datetime.now(UTC).isoformat(),
            "finished_at": datetime.now(UTC).isoformat(),
        },
    )
    repository.save(
        "finding",
        "code-test-finding",
        {
            "finding_id": "code-test-finding",
            "title": "Synthetic test path match",
            "description": "Synthetic fixture only.",
            "severity": "high",
            "fingerprint": "synthetic-test-path-fingerprint",
            "scanner": "code-assessment",
            "rule_id": "API-AUTH-MISSING",
            "confidence": "likely",
            "location": "tests/test_routes.py:20",
            "created_at": datetime.now(UTC).isoformat(),
        },
    )
    score = {
        item["module"]: item
        for item in DashboardIntelligence(repository, DashboardAlerts(repository)).score_modules()
    }["Code Assessment"]

    assert score["score"] == 100
    assert score["findings"][0]["penalty"] == 0
    assert score["findings"][0]["assessment_bucket"] == "probably_low_risk"
    assert score["findings"][0]["score_factor"] == 0.0
    assert "factor 0.0 and do not reduce the score" in score["findings"][0]["excluded_reason"]
    assert score["score_ledger_total"] == score["score"]
    assert repository.get("finding", "code-test-finding")["severity"] == "high"
    repository.close()


def test_code_assessment_score_uses_full_and_reduced_triage_weights(
    tmp_path, authorize_local_repository
):
    repository = SQLiteRepository(tmp_path / "triage-score.sqlite3")
    authorize_local_repository(repository)
    repository.save(
        "scan",
        "code-scan-triage",
        {
            "scan_id": "code-scan-triage",
            "scanner": "code-assessment",
            "status": "complete",
            "code_assessment": {"files_scanned": 1},
            "coverage": {"not_assessed": []},
            "started_at": datetime.now(UTC).isoformat(),
            "finished_at": datetime.now(UTC).isoformat(),
        },
    )
    for finding_id, rule_id, line in (
        ("worth-api-auth", "API-AUTH-MISSING", 10),
        ("verify-csrf", "CSRF-DISABLED", 20),
        ("weak-api-auth", "API-AUTH-MISSING", 30),
    ):
        repository.save(
            "finding",
            finding_id,
            {
                "finding_id": finding_id,
                "title": "Synthetic score fixture",
                "description": "Synthetic fixture only.",
                "severity": "high",
                "fingerprint": f"synthetic-{finding_id}",
                "scanner": "code-assessment",
                "rule_id": rule_id,
                "confidence": "likely",
                "verdict": "likely" if finding_id == "weak-api-auth" else "confirmed",
                **({"confidence": "possible"} if finding_id == "weak-api-auth" else {}),
                "location": f"src/routes.py:{line}",
                "created_at": datetime.now(UTC).isoformat(),
            },
        )

    score = {
        item["module"]: item
        for item in DashboardIntelligence(repository, DashboardAlerts(repository)).score_modules()
    }["Code Assessment"]
    findings = {finding["finding_id"]: finding for finding in score["findings"]}

    assert score["score"] == 62
    assert findings["worth-api-auth"]["score_factor"] == 1.0
    assert abs(findings["worth-api-auth"]["penalty"] - 20) < 0.01
    assert findings["verify-csrf"]["score_factor"] == 0.5
    assert abs(findings["verify-csrf"]["penalty"] - 10) < 0.01
    assert findings["weak-api-auth"]["severity"] == "medium"
    assert findings["weak-api-auth"]["original_severity"] == "high"
    assert findings["weak-api-auth"]["penalty"] < 7.71
    assert score["score_ledger_total"] == score["score"]
    repository.close()


def test_local_nuclei_adapter_scan_is_scored_under_website_auditor(
    tmp_path, authorize_local_repository
):
    repository = SQLiteRepository(tmp_path / "nuclei-adapter-score.sqlite3")
    authorize_local_repository(repository)
    repository.execution_provenance_context = lambda _context: nullcontext()
    template_id = "local-approved-template.yaml"

    class LocalNucleiExecutor:
        approved_templates = {template_id: "a" * 64}

        def run(self, *, target: str, parameters: dict[str, object]) -> NucleiScanResult:
            assert target == "8.8.8.10"
            assert parameters["profile"] == "safe_web_checks"
            return NucleiScanResult(
                target=target,
                findings=(),
                finding_count=0,
                tool_version="3.4.0-local-test",
                finished_at=datetime.now(UTC).isoformat(),
            )

    adapter = GovernedNucleiAdapter(repository, LocalNucleiExecutor())
    adapter.evidence = SimpleNamespace(
        ingest=lambda *_args, **_kwargs: (
            "nuclei-local-test-scan",
            SimpleNamespace(content_sha256="b" * 64),
        )
    )
    user_id = repository._local_operator_user_id
    organization_id = repository._local_operator_organization_id
    assert user_id and organization_id
    now = datetime.now(UTC)
    context = ExecutionContext(
        version=1,
        job_id=str(uuid4()),
        organization_id=organization_id,
        requester_user_id=user_id,
        engagement_id=str(uuid4()),
        assignment_roles=("owner",),
        asset_id=str(uuid4()),
        target="8.8.8.10",
        asset_type="ip",
        technique="vulnerability_scan",
        action_class="controlled_active",
        scope_revision_id=str(uuid4()),
        authorization_id=str(uuid4()),
        policy_decision_id=str(uuid4()),
        request_digest="c" * 64,
        adapter_id="builtin.governed-nuclei",
        adapter_version="1",
        operation_parameters={"profile": "safe_web_checks", "templates": [template_id]},
        created_at=now.isoformat(),
        expires_at=(now + timedelta(minutes=1)).isoformat(),
    )
    control = SimpleNamespace(
        report_progress=lambda *_args: None,
        authorize_external_action=lambda *_args: None,
        check_cancelled=lambda: None,
    )
    adapter.execute(
        context,
        {"profile": "safe_web_checks", "templates": [template_id]},
        control,
    )
    scores = {
        item["module"]: item
        for item in DashboardIntelligence(repository, DashboardAlerts(repository)).score_modules()
    }
    assert scores["Website Auditor"]["checks_completed"] == 1
    assert scores["Website Auditor"]["score"] is not None
    assert scores["Website Auditor"]["score"] > 0
    assert scores["Code Assessment"]["checks_completed"] == 0
    repository.close()
