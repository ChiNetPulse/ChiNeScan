from __future__ import annotations

import json
from pathlib import Path

from chinescan.core.orchestration.code_rules import RULES
from scripts.assess_noise import (
    format_summary,
    measure_analysis_timing,
    measure_corpus,
    measure_heldout_corpus,
    measure_tree,
)

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "samples.json"
_CORPUS_PRECISION_FLOORS = {rule.rule_id: 0.3846 for rule in RULES}
_CORPUS_PRECISION_FLOORS.update(
    dict.fromkeys(
        {
            "DYNAMIC-EVAL",
            "NODE-EXEC-INTERPOLATION",
            "PY-SHELL",
            "SQL-INJECTION",
            "NOSQL-OPERATOR-INJECTION",
            "PATH-TRAVERSAL",
            "XSS-DANGEROUS-HTML",
            "JWT-NO-EXPIRY",
            "CSRF-DISABLED",
            "HARDCODED-CREDENTIAL",
            "CORS-WILDCARD-CREDENTIALS",
            "TLS-VERIFY-DISABLED",
            "LOGIN-NO-RATE-LIMIT",
            "UPLOAD-NO-CHECKS",
            "EMPTY-CATCH",
            "SWALLOWED-PROMISE",
            "ASYNC-ROUTE-ERROR",
        },
        0.625,
    )
)
_CORPUS_PRECISION_FLOORS.update(
    dict.fromkeys(
        {
            "JWT-NO-EXPIRY",
            "CSRF-DISABLED",
            "HARDCODED-CREDENTIAL",
            "NEXT-PUBLIC-SECRET",
        },
        0.9,
    )
)
_CORPUS_PRECISION_FLOORS.update(
    {
        "MISSING-SECURITY-HEADERS": 0.9,
        "LOGIN-NO-RATE-LIMIT": 0.9,
        "UPLOAD-NO-CHECKS": 0.9,
        "EMPTY-CATCH": 0.9,
        "SWALLOWED-PROMISE": 0.9,
        "ASYNC-ROUTE-ERROR": 0.9,
        "SENSITIVE-CONSOLE-LOG": 0.9,
        "SECURITY-TODO": 0.9,
        "CORS-WILDCARD-CREDENTIALS": 0.9,
        "TLS-VERIFY-DISABLED": 0.9,
        "OPEN-REDIRECT": 0.9,
        "SSRF-USER-URL": 0.9,
    }
)
_CORPUS_PRECISION_FLOORS.update({"API-AUTH-MISSING": 0.9})
_CORPUS_PRECISION_FLOORS.update(
    dict.fromkeys(
        {
            "DYNAMIC-EVAL",
            "NODE-EXEC-INTERPOLATION",
            "PY-SHELL",
            "SQL-INJECTION",
            "IDOR-RESOURCE-ID",
            "NOSQL-OPERATOR-INJECTION",
            "PATH-TRAVERSAL",
            "JWT-ALG-NONE",
            "COOKIE-FLAGS",
            "VERBOSE-ERROR-EXPOSURE",
            "REQUEST-NO-SCHEMA",
            "CLIENT-COMPONENT-SECRET",
            "XSS-DANGEROUS-HTML",
        },
        0.9,
    )
)


def test_labelled_synthetic_corpus_reports_rule_precision_and_recall(capsys):
    metrics = measure_corpus(CORPUS)
    assert {row["rule_id"] for row in metrics["per_rule"]} == {rule.rule_id for rule in RULES}
    assert metrics["macro_recall"] == 1.0
    assert metrics["sample_count_per_rule"] == 13
    assert all(row["positive_samples"] == 5 for row in metrics["per_rule"])
    assert all(row["false_positive_candidates"] == 8 for row in metrics["per_rule"])
    assert all(row["true_positive"] == 5 for row in metrics["per_rule"])
    assert all(row["false_negative"] == 0 for row in metrics["per_rule"])
    assert all(
        row["precision"] >= _CORPUS_PRECISION_FLOORS[row["rule_id"]] for row in metrics["per_rule"]
    )
    print(format_summary(metrics, by_rule=True))
    assert "HARDCODED-CREDENTIAL" in capsys.readouterr().out


def test_credential_corpus_samples_are_encoded_but_keep_full_recall():
    manifest = json.loads(CORPUS.read_text(encoding="utf-8"))
    credential = next(row for row in manifest["rules"] if row["rule_id"] == "HARDCODED-CREDENTIAL")
    assert all(
        isinstance(sample, dict)
        and sample.get("encoding") == "split-utf8"
        and all(len(part) <= 5 for part in sample.get("parts", []))
        for sample in credential["positive_samples"]
    )
    metrics = measure_corpus(CORPUS)
    result = next(row for row in metrics["per_rule"] if row["rule_id"] == "HARDCODED-CREDENTIAL")
    assert result["true_positive"] == 5
    assert result["false_negative"] == 0
    assert result["recall"] == 1.0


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


def test_credential_cookie_and_jwt_rules_pass_new_post_tuning_heldout_corpus():
    heldout = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "rules-heldout-batch7.json"
    metrics = measure_heldout_corpus(heldout)

    assert {row["rule_id"] for row in metrics["per_rule"]} == {
        "CLIENT-COMPONENT-SECRET",
        "COOKIE-FLAGS",
        "JWT-ALG-NONE",
    }
    for row in metrics["per_rule"]:
        assert row["true_positive_samples"] == 3, row["rule_id"]
        assert row["false_positive_candidates"] == 4, row["rule_id"]
        assert row["true_positive"] == 3, row["rule_id"]
        assert row["false_positive"] == 0, row["rule_id"]
        assert row["false_negative"] == 0, row["rule_id"]
        assert row["precision"] >= 0.85, row["rule_id"]
        assert row["recall"] == 1.0, row["rule_id"]


def test_all_builtin_rules_have_post_tuning_heldout_coverage():
    heldout_paths = sorted(
        (ROOT / "tests" / "fixtures" / "code_assessment_corpus").glob("*-heldout*.json")
    )
    covered: set[str] = set()
    for path in heldout_paths:
        metrics = measure_heldout_corpus(path)
        for row in metrics["per_rule"]:
            covered.add(row["rule_id"])
            assert row["precision"] >= 0.85, row["rule_id"]
            assert row["recall"] == 1.0, row["rule_id"]

    assert covered == {rule.rule_id for rule in RULES}


def test_injection_rules_pass_separate_post_tuning_heldout_corpus():
    heldout = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "rules-heldout-batch1.json"
    metrics = measure_heldout_corpus(heldout)

    assert {row["rule_id"] for row in metrics["per_rule"]} == {
        "DYNAMIC-EVAL",
        "NODE-EXEC-INTERPOLATION",
        "PY-SHELL",
        "SQL-INJECTION",
    }
    for row in metrics["per_rule"]:
        assert row["true_positive"] == 3, row["rule_id"]
        assert row["false_negative"] == 0, row["rule_id"]
        assert row["false_positive"] == 0, row["rule_id"]
        assert row["precision"] >= 0.85, row["rule_id"]
        assert row["recall"] == 1.0, row["rule_id"]


def test_context_rules_pass_separate_post_tuning_heldout_corpus():
    heldout = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "rules-heldout-batch2.json"
    metrics = measure_heldout_corpus(heldout)

    assert {row["rule_id"] for row in metrics["per_rule"]} == {
        "API-AUTH-MISSING",
        "NOSQL-OPERATOR-INJECTION",
        "PATH-TRAVERSAL",
        "XSS-DANGEROUS-HTML",
    }
    for row in metrics["per_rule"]:
        assert row["true_positive"] == 3, row["rule_id"]
        assert row["false_negative"] == 0, row["rule_id"]
        assert row["false_positive"] == 0, row["rule_id"]
        assert row["precision"] >= 0.85, row["rule_id"]
        assert row["recall"] == 1.0, row["rule_id"]


def test_auth_and_credential_rules_pass_post_tuning_heldout_corpus():
    heldout = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "rules-heldout-batch3.json"
    metrics = measure_heldout_corpus(heldout)

    assert {row["rule_id"] for row in metrics["per_rule"]} == {
        "JWT-NO-EXPIRY",
        "CSRF-DISABLED",
        "HARDCODED-CREDENTIAL",
        "NEXT-PUBLIC-SECRET",
    }
    for row in metrics["per_rule"]:
        assert row["true_positive"] == 3, row["rule_id"]
        assert row["false_negative"] == 0, row["rule_id"]
        assert row["false_positive"] == 0, row["rule_id"]
        assert row["precision"] >= 0.85, row["rule_id"]
        assert row["recall"] == 1.0, row["rule_id"]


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


def test_analysis_timing_reports_only_rule_ids_and_aggregate_seconds(tmp_path):
    source = tmp_path / "src" / "sample.ts"
    source.parent.mkdir()
    source.write_text("return fetch(request.query.url);\n", encoding="utf-8")

    metrics = measure_analysis_timing(tmp_path)

    assert metrics["files_analyzed"] == 1
    assert metrics["comment_mask_calls"] >= 1
    assert metrics["comment_mask_seconds"] >= 0
    assert metrics["total_rule_analysis_seconds"] >= 0
    assert set(metrics["rule_analysis_seconds"]) == {rule.rule_id for rule in RULES}
    serialized = json.dumps(metrics, sort_keys=True)
    assert str(tmp_path) not in serialized
    assert "sample.ts" not in serialized


def test_transport_and_redirect_rules_pass_post_tuning_heldout_corpus():
    heldout = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "rules-heldout-batch4.json"
    metrics = measure_heldout_corpus(heldout)

    assert {row["rule_id"] for row in metrics["per_rule"]} == {
        "CORS-WILDCARD-CREDENTIALS",
        "TLS-VERIFY-DISABLED",
        "OPEN-REDIRECT",
        "SSRF-USER-URL",
    }
    for row in metrics["per_rule"]:
        assert row["true_positive"] == 3, row["rule_id"]
        assert row["false_negative"] == 0, row["rule_id"]
        assert row["false_positive"] == 0, row["rule_id"]
        assert row["precision"] >= 0.85, row["rule_id"]
        assert row["recall"] == 1.0, row["rule_id"]


def test_context_and_handler_rules_pass_post_tuning_heldout_corpus():
    heldout = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "rules-heldout-batch5.json"
    metrics = measure_heldout_corpus(heldout)

    assert {row["rule_id"] for row in metrics["per_rule"]} == {
        "MISSING-SECURITY-HEADERS",
        "LOGIN-NO-RATE-LIMIT",
        "UPLOAD-NO-CHECKS",
        "EMPTY-CATCH",
    }
    for row in metrics["per_rule"]:
        assert row["true_positive"] == 3, row["rule_id"]
        assert row["false_negative"] == 0, row["rule_id"]
        assert row["false_positive"] == 0, row["rule_id"]
        assert row["precision"] >= 0.85, row["rule_id"]
        assert row["recall"] == 1.0, row["rule_id"]


def test_logging_sensitive_length_is_not_a_sensitive_value(tmp_path: Path):
    source = tmp_path / "src" / "app.ts"
    source.parent.mkdir()
    source.write_text('console.log("token length", accessToken.length);', encoding="utf-8")

    from chinescan.core.orchestration.code_rules import analyze_source

    assert "SENSITIVE-CONSOLE-LOG" not in {
        finding.rule_id
        for finding in analyze_source(tmp_path, source, source.read_text(), is_test=False)
    }


def test_final_rules_pass_post_tuning_heldout_corpus():
    heldout = ROOT / "tests" / "fixtures" / "code_assessment_corpus" / "rules-heldout-batch6.json"
    metrics = measure_heldout_corpus(heldout)

    assert {row["rule_id"] for row in metrics["per_rule"]} == {
        "SWALLOWED-PROMISE",
        "ASYNC-ROUTE-ERROR",
        "SENSITIVE-CONSOLE-LOG",
        "SECURITY-TODO",
    }
    for row in metrics["per_rule"]:
        assert row["true_positive"] == 3, row["rule_id"]
        assert row["false_negative"] == 0, row["rule_id"]
        assert row["false_positive"] == 0, row["rule_id"]
        assert row["precision"] >= 0.85, row["rule_id"]
        assert row["recall"] == 1.0, row["rule_id"]
