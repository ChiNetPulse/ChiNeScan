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
            assert target == "127.0.0.1"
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
        target="127.0.0.1",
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
