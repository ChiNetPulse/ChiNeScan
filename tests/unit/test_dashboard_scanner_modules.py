from datetime import UTC, datetime

from chinescan.core.dashboard_alerts import DashboardAlerts
from chinescan.core.dashboard_intelligence import DashboardIntelligence
from chinescan.core.storage.sqlite import SQLiteRepository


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
