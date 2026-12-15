from __future__ import annotations

import json
from pathlib import Path

from chinescan.core.orchestration.code_rules import RULES
from scripts.assess_noise import (
    format_summary,
    measure_corpus,
    measure_heldout_corpus,
    measure_tree,
)

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "samples.json"
_CORPUS_PRECISION_FLOORS = {rule.rule_id: 0.5 for rule in RULES}
_CORPUS_PRECISION_FLOORS.update(
    {
        "API-AUTH-MISSING": 1.0,
        "COOKIE-FLAGS": 1.0,
        "CLIENT-COMPONENT-SECRET": 1.0,
        "IDOR-RESOURCE-ID": 1.0,
        "JWT-ALG-NONE": 1.0,
        "REQUEST-NO-SCHEMA": 1.0,
        "VERBOSE-ERROR-EXPOSURE": 1.0,
    }
)


def test_labelled_synthetic_corpus_reports_rule_precision_and_recall(capsys):
    metrics = measure_corpus(CORPUS)
    assert {row["rule_id"] for row in metrics["per_rule"]} == {rule.rule_id for rule in RULES}
    assert metrics["macro_recall"] == 1.0
    assert all(row["true_positive"] == 3 for row in metrics["per_rule"])
    assert all(row["false_negative"] == 0 for row in metrics["per_rule"])
    assert all(
        row["precision"] >= _CORPUS_PRECISION_FLOORS[row["rule_id"]] for row in metrics["per_rule"]
    )
    print(format_summary(metrics, by_rule=True))
    assert "HARDCODED-CREDENTIAL" in capsys.readouterr().out


def test_authorization_rules_pass_separate_post_tuning_heldout_corpus(capsys):
    heldout = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "authorization-heldout.json"
    metrics = measure_heldout_corpus(heldout)
    assert len(metrics["per_rule"]) == 4
    for rule in metrics["per_rule"]:
        assert rule["true_positive"] == 3, rule["rule_id"]
        assert rule["false_negative"] == 0, rule["rule_id"]
        assert rule["false_positive"] == 0, rule["rule_id"]
        assert rule["precision"] >= 0.85, rule["rule_id"]
        assert rule["recall"] == 1.0, rule["rule_id"]
    print("HELD-OUT AUTHORIZATION RULE | TP | FP | PRECISION | RECALL")
    for row in metrics["per_rule"]:
        print(
            f"{row['rule_id']} | {row['true_positive']} | {row['false_positive']} | "
            f"{row['precision']:.4f} | {row['recall']:.4f}"
        )
    assert "REQUEST-NO-SCHEMA" in capsys.readouterr().out


def test_tree_metrics_never_emit_source_or_target_path(tmp_path):
    marker = "SYNTHETIC-PRIVATE-CANARY-7zQp9m"
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "sample.ts").write_text(f"const password = '{marker}';\n", encoding="utf-8")

    metrics = measure_tree(tmp_path)
    serialized = json.dumps(metrics, sort_keys=True)

    assert metrics["findings"]["total"] >= 1
    assert metrics["evidence_quality"]["evidence_kind"].get("pattern_match", 0) >= 1
    assert "missing" not in metrics["evidence_quality"]["evidence_kind"]
    assert marker not in serialized
    assert str(tmp_path) not in serialized
    assert "code_excerpt" not in serialized
    summary = format_summary(metrics, by_rule=True)
    assert marker not in summary
    assert str(tmp_path) not in summary
