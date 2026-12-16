from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from chinescan.core.dashboard_alerts import AlertStateError, DashboardAlerts
from chinescan.core.dashboard_intelligence import SCORE_FORMULA, DashboardIntelligence
from chinescan.core.errors import StorageError
from chinescan.core.storage.sqlite import SQLiteRepository


def _service(tmp_path):
    repository = SQLiteRepository(tmp_path / "alerts.sqlite3")
    return repository, DashboardAlerts(repository)


def _item():
    return {
        "fingerprint": "new_critical_finding:f-1",
        "rule_id": "new_critical_finding",
        "title": "New critical finding",
        "description": "A critical item was recorded.",
        "severity": "critical",
        "module": "Code Assessment",
    }


def test_alert_dedup_state_transitions_and_append_only_audit(tmp_path):
    repository, alerts = _service(tmp_path)
    first = alerts.create_once(_item())
    second = alerts.create_once(_item())
    assert first["alert_id"] == second["alert_id"]
    assert second["occurrence_count"] == 2
    assert [entry["action"] for entry in alerts.audit(first["alert_id"])] == [
        "created",
        "deduplicated",
    ]

    snooze_until = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    snoozed = alerts.transition(first["alert_id"], "snooze", "analyst", snoozed_until=snooze_until)
    assert snoozed["state"] == "snoozed"
    assert alerts.transition(first["alert_id"], "acknowledge", "analyst")["state"] == "acknowledged"
    assert alerts.transition(first["alert_id"], "resolve", "analyst")["state"] == "resolved"
    assert [entry["action"] for entry in alerts.audit(first["alert_id"])] == [
        "created",
        "deduplicated",
        "snoozed",
        "acknowledged",
        "resolved",
    ]
    with repository.engine.connect() as connection:
        with pytest.raises(Exception, match="append-only"):
            connection.exec_driver_sql("DELETE FROM dashboard_alert_audit")
        with pytest.raises(Exception, match="append-only"):
            connection.exec_driver_sql("UPDATE dashboard_alert_audit SET details='{}'")
    repository.close()


def test_invalid_alert_transition_is_rejected(tmp_path):
    _repository, alerts = _service(tmp_path)
    alert = alerts.create_once(_item())
    alerts.transition(alert["alert_id"], "resolve", "analyst")
    with pytest.raises(AlertStateError, match="Cannot acknowledge"):
        alerts.transition(alert["alert_id"], "acknowledge", "analyst")


def test_malware_triage_is_scored_and_persisted_alert_refresh_is_idempotent(
    tmp_path, authorize_local_repository
):
    repository, alerts = _service(tmp_path)
    authorize_local_repository(repository)
    repository.save(
        "malware_analysis",
        "triage-1",
        {
            "analysis_id": "triage-1",
            "status": "complete",
            "created_at": datetime.now(UTC).isoformat(),
            "result": {
                "verdict": "likely-malicious",
                "indicator_count": 2,
                "warnings": [],
            },
        },
    )
    intelligence = DashboardIntelligence(repository, alerts)
    score = next(
        item for item in intelligence.score_modules() if item["module"] == "Malware Triage"
    )
    assert score["score"] is not None
    assert score["checks_completed"] == 1
    assert score["findings"][0]["severity"] == "critical"

    intelligence.refresh_alerts()
    intelligence.refresh_alerts()
    alert = alerts.list_alerts()[0]
    assert alert["rule_id"] == "malware_triage_hit"
    assert alert["occurrence_count"] == 1
    assert len(alerts.audit(alert["alert_id"])) == 1
    repository.close()


def test_scoring_fallback_uses_persisted_inputs_and_keeps_empty_state_honest():
    scored = DashboardIntelligence._fallback_score(
        {
            "module": "Code Assessment",
            "checks_completed": 1,
            "checks_total": 2,
            "findings": [{"severity": "high", "confidence": 0.8, "age_days": 0}],
        }
    )
    assert scored["score"] == 55
    assert scored["checks_completed"] == 1
    assert scored["finding_penalty"] == 20
    assert "persisted assessment inputs" in scored["why_this_score"]

    reconciled = DashboardIntelligence._add_score_ledger(
        scored,
        [
            {
                "finding_id": "synthetic-high",
                "severity": "high",
                "confidence": 0.8,
                "age_days": 0.0,
                "score_factor": 1.0,
                "effective_confidence": 0.8,
                "assessment_bucket": None,
                "excluded_reason": "",
            }
        ],
        {"not_assessed_checks": ["Synthetic uncovered check"]},
    )
    assert reconciled["score_ledger_total"] == reconciled["score"]
    assert any(
        line["kind"] == "coverage" and "Synthetic uncovered check" in line["detail"]
        for line in reconciled["score_ledger"]
    )
    assert any(line["kind"] == "rounding" for line in reconciled["score_ledger"])
    assert any(line["kind"] == "clamping" for line in reconciled["score_ledger"])

    capped_input = DashboardIntelligence._fallback_score(
        {
            "module": "Synthetic module",
            "checks_completed": 1,
            "checks_total": 2,
            "findings": [
                {"severity": "critical", "confidence": 1.0, "age_days": 0.0} for _ in range(4)
            ],
        }
    )
    capped_meta = [
        {
            "finding_id": f"synthetic-critical-{index}",
            "severity": "critical",
            "confidence": 1.0,
            "age_days": 0.0,
            "score_factor": 1.0,
            "effective_confidence": 1.0,
            "assessment_bucket": None,
            "excluded_reason": "",
        }
        for index in range(4)
    ]
    capped = DashboardIntelligence._add_score_ledger(
        capped_input,
        capped_meta,
        {"not_assessed_checks": ["Synthetic uncovered check"]},
    )
    assert capped["score"] == 0
    assert capped["score_ledger_total"] == 0
    assert (
        next(line for line in capped["score_ledger"] if line["kind"] == "finding_cap")["points"]
        == 60
    )
    assert (
        next(line for line in capped["score_ledger"] if line["kind"] == "clamping")["points"] == 25
    )

    empty = DashboardIntelligence._fallback_score(
        {"module": "Log Analysis", "checks_completed": 0, "checks_total": 0, "findings": []}
    )
    assert empty["score"] is None
    assert "no checks have completed" in empty["why_this_score"]


def test_python_and_rust_score_formula_documents_identical_triage_factors() -> None:
    rust_source = (
        Path(__file__).parents[2] / "engine" / "crates" / "scoring" / "src" / "lib.rs"
    ).read_text(encoding="utf-8")

    assert SCORE_FORMULA in rust_source
    assert "worth-fixing=1.0" in SCORE_FORMULA
    assert "verify-before-changing=0.5" in SCORE_FORMULA
    assert "low-risk/suppressed=0.0" in SCORE_FORMULA


def test_security_signal_persists_without_tenant_repository_access(tmp_path):
    repository, alerts = _service(tmp_path)
    intelligence = DashboardIntelligence(repository, alerts)
    signal = {
        "key": "csrf-block:test-request",
        "kind": "authorization_block",
        "summary": "A same-origin request failed CSRF validation.",
        "module": "Security Dashboard",
    }
    # No organization context is established: this operation is limited to
    # persisting the server-generated security signal and cannot scan records.
    persisted = intelligence.record_security_signal(signal)
    assert len(persisted) == 1
    assert persisted[0]["rule_id"] == "authorization_guard_block"
    with pytest.raises(StorageError, match="authorized organization context"):
        intelligence.refresh_alerts()
    repository.close()


def test_python_score_fallback_uses_persisted_inputs_and_a_breakdown():
    result = DashboardIntelligence._fallback_score(
        {
            "module": "Code Assessment",
            "checks_completed": 1,
            "checks_total": 3,
            "findings": [{"severity": "critical", "confidence": 0.8, "age_days": 60}],
        }
    )
    assert result["score"] == 51
    assert result["checks_not_assessed"] == 2
    assert result["findings"][0]["penalty"] == 16.0
    assert result["inputs"]["findings"][0]["severity"] == "critical"
    assert "Based on 1 checks, 2 not assessed" in result["why_this_score"]
