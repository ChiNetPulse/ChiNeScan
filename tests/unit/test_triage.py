"""Unit and API tests for deterministic Code Assessment finding triage."""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime

from fastapi.testclient import TestClient

from chinescan.core.assessment_report import (
    build_assessment_report,
    build_supabase_controls_inventory,
    render_assessment_report_markdown,
)
from chinescan.core.models.common import (
    Confidence,
    FindingCategory,
    FindingVerdict,
    Severity,
)
from chinescan.core.models.finding import Finding
from chinescan.core.models.investigation import CoverageReport, Scan
from chinescan.core.orchestration.code_rules import RULES
from chinescan.core.orchestration.code_scan import detect_project
from chinescan.core.organizations import OrganizationService
from chinescan.core.triage import (
    HONEST_SCOPE_STATEMENT,
    extract_group_key,
    infer_framework_hints,
    not_covered_checklist,
    triage_finding,
)
from chinescan.web.app import create_app
from chinescan.web.auth import (
    create_operator,
    operator_auth_epoch,
    operator_email,
    operator_identity_id,
)


def test_triage_probably_low_risk_for_non_prod_paths_low_confidence_and_placeholders() -> None:
    for path in (
        "tests/unit/test_auth.py",
        "fixtures/sample_config.json",
        "examples/demo/app.ts",
        "vendor/lib/helper.py",
        "src/debug/network_config.xml",
        "qa/smoke.ts",
        "scripts/seed.py",
        "docs/snippet.py",
        "dist/bundle.js",
    ):
        result = triage_finding(
            {
                "rule_id": "EMPTY-CATCH",
                "severity": "high",
                "confidence": "high",
                "verdict": "confirmed",
                "location": path,
            }
        )
        assert result["bucket"] == "probably_low_risk", path

    real_secret = triage_finding(
        {
            "rule_id": "HARDCODED-CREDENTIAL",
            "severity": "high",
            "confidence": "likely",
            "verdict": "likely",
            "location": "tests/fixtures/config.py",
            "code_excerpt": "SERVICE_PASSWORD = 'live-secret-value'",
        }
    )
    assert real_secret["bucket"] == "worth_fixing"
    assert real_secret["severity"] == "high"


def test_missing_evidence_and_unreachable_paths_are_auditable_and_not_actionable() -> None:
    no_line = triage_finding(
        {
            "rule_id": "DYNAMIC-EVAL",
            "severity": "high",
            "confidence": "likely",
            "verdict": "likely",
            "location": "src/app.ts",
            "line_numbers": [],
            "evidence": "pattern_match",
        }
    )
    assert no_line["bucket"] == "verify_before_changing"
    assert "EVIDENCE_LINE_MISSING" in no_line["reason_codes"]
    assert no_line["confidence_explanation"]

    no_evidence = triage_finding(
        {
            "rule_id": "DYNAMIC-EVAL",
            "severity": "high",
            "confidence": "likely",
            "verdict": "likely",
            "location": "src/app.ts:12",
            "line_numbers": [12],
            "evidence": None,
        }
    )
    assert no_evidence["bucket"] == "verify_before_changing"
    assert "EVIDENCE_KIND_UNAVAILABLE" in no_evidence["reason_codes"]

    unreachable = triage_finding(
        {
            "rule_id": "DYNAMIC-EVAL",
            "severity": "medium",
            "confidence": "confirmed",
            "verdict": "confirmed",
            "location": "src/app.ts:13",
            "line_numbers": [13],
            "evidence": "pattern_match",
            "tags": ["dead-code"],
        }
    )
    assert unreachable["bucket"] == "verify_before_changing"
    assert "UNREACHABLE_CODE_PATH" in unreachable["reason_codes"]


def test_assessment_partition_and_audit_preserve_every_original_finding() -> None:
    findings = [
        {
            "rule_id": "SQL-INJECTION",
            "title": "Query uses untrusted input",
            "description": "Synthetic query reaches an SQL execution call.",
            "severity": "high",
            "confidence": "high",
            "verdict": "confirmed",
            "location": "src/query.py:12",
            "line_numbers": [12],
            "evidence": "pattern_match",
        },
        {
            "rule_id": "DYNAMIC-EVAL",
            "title": "Missing line evidence",
            "severity": "high",
            "confidence": "likely",
            "verdict": "likely",
            "location": "src/legacy.ts",
            "line_numbers": [],
            "evidence": "pattern_match",
        },
        {
            "rule_id": "EMPTY-CATCH",
            "title": "Non-production example",
            "severity": "high",
            "confidence": "high",
            "verdict": "confirmed",
            "location": "tests/examples/test_demo.py:8",
            "line_numbers": [8],
            "evidence": "pattern_match",
        },
    ]
    report = build_assessment_report(findings)
    partition = report["triage_partition"]
    assert partition["unfiltered_findings"] == 3
    assert partition["partition_total"] == 3
    assert partition["by_bucket"] == {
        "probably_low_risk": 1,
        "verify_before_changing": 1,
        "worth_fixing": 1,
    }
    audit = report["suppression_audit"]
    assert audit["demoted_findings"] == 2
    assert sum(partition["by_bucket"].values()) == partition["unfiltered_findings"]
    assert {item["reason_code"] for item in audit["by_reason_rule_path"]} >= {
        "EVIDENCE_LINE_MISSING",
    }


def test_critical_concrete_finding_remains_actionable_with_visible_confidence() -> None:
    result = triage_finding(
        {
            "rule_id": "DYNAMIC-EVAL",
            "severity": "critical",
            "confidence": "confirmed",
            "verdict": "confirmed",
            "location": "src/app.ts:14",
            "line_numbers": [14],
            "evidence": "pattern_match",
        }
    )
    assert result["bucket"] == "worth_fixing"
    assert result["severity"] == "critical"
    assert "Confidence is confirmed" in result["confidence_explanation"]

    low_conf = triage_finding(
        {
            "rule_id": "EMPTY-CATCH",
            "severity": "low",
            "confidence": "low",
            "verdict": "weak_lead",
            "location": "src/app.ts",
        }
    )
    assert low_conf["bucket"] == "probably_low_risk"

    for excerpt in (
        "const host = 'api.example.test';",
        "url = 'https://service.invalid/v1'",
        "BASE_URL = 'http://127.0.0.1:8080'",
        "PASSWORD = 'changeme'",
        "TOKEN = 'your-api-token-here'",
        "STRIPE_KEY = '" + "sk_" + "test_" + "1234567890abcdef'",
    ):
        placeholder = triage_finding(
            {
                "rule_id": "HARDCODED-CREDENTIAL",
                "severity": "high",
                "confidence": "high",
                "verdict": "confirmed",
                "location": "src/config.py",
                "code_excerpt": excerpt,
            }
        )
        assert placeholder["bucket"] == "probably_low_risk", excerpt
        assert "SECRET_PLACEHOLDER" in placeholder["reason_codes"]


def test_triage_verify_before_changing_and_patch_safety() -> None:
    exported = triage_finding(
        {
            "rule_id": "ANDROID-EXPORTED-NO-PERMISSION",
            "severity": "medium",
            "confidence": "high",
            "verdict": "confirmed",
            "location": "android/app/src/main/AndroidManifest.xml",
            "remediation_before": 'android:exported="true"',
            "remediation_after": (
                'android:exported="true" android:permission="your.signature.permission"'
            ),
        }
    )
    assert exported["bucket"] == "verify_before_changing"
    assert "launcher" in exported["verify_first"].casefold()
    assert exported["patch_safety"]["safe_to_apply_blindly"] is False

    broad_intent = triage_finding(
        {
            "rule_id": "ANDROID-BROAD-INTENT-FILTER",
            "severity": "info",
            "confidence": "high",
            "verdict": "confirmed",
            "location": "android/app/src/main/AndroidManifest.xml",
            "remediation_after": (
                '<data android:scheme="https" android:host="links.example.invalid" />'
            ),
        }
    )
    assert broad_intent["bucket"] == "verify_before_changing"
    assert broad_intent["patch_safety"]["safe_to_apply_blindly"] is False

    cleartext_prod = triage_finding(
        {
            "rule_id": "ANDROID-CLEARTEXT-TRAFFIC",
            "severity": "medium",
            "confidence": "high",
            "verdict": "confirmed",
            "location": "android/app/src/main/AndroidManifest.xml",
        }
    )
    assert cleartext_prod["bucket"] == "verify_before_changing"

    cleartext_debug = triage_finding(
        {
            "rule_id": "ANDROID-CLEARTEXT-TRAFFIC",
            "severity": "medium",
            "confidence": "high",
            "verdict": "confirmed",
            "location": "android/app/src/debug/AndroidManifest.xml",
        }
    )
    assert cleartext_debug["bucket"] == "probably_low_risk"

    firebase = triage_finding(
        {
            "rule_id": "FIREBASE-API-KEY-INFO",
            "severity": "info",
            "confidence": "high",
            "verdict": "confirmed",
            "location": "lib/firebase_options.dart",
        }
    )
    assert firebase["bucket"] == "verify_before_changing"

    anon_key = triage_finding(
        {
            "rule_id": "NEXT-PUBLIC-SECRET",
            "severity": "medium",
            "confidence": "possible",
            "verdict": "needs_manual_review",
            "location": "src/lib/supabase.ts",
            "code_excerpt": "const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;",
        }
    )
    assert anon_key["bucket"] == "verify_before_changing"
    assert "PUBLIC_CLIENT_KEY_VERIFY_SCOPE" in anon_key["reason_codes"]

    cors = triage_finding(
        {
            "rule_id": "CORS-WILDCARD-CREDENTIALS",
            "severity": "high",
            "confidence": "possible",
            "verdict": "needs_manual_review",
            "location": "src/server.ts",
        }
    )
    assert cors["bucket"] == "verify_before_changing"

    unresolved = triage_finding(
        {
            "rule_id": "CUSTOM-RULE",
            "severity": "medium",
            "confidence": "high",
            "verdict": "confirmed",
            "location": "src/handler.py",
            "controls_considered": ["Auth middleware: not verified in this file"],
            "why_not_higher": "Depends on gateway auth enforcement.",
        }
    )
    assert unresolved["bucket"] == "verify_before_changing"
    assert any("Unresolved condition" in reason for reason in unresolved["reasons"])


def test_triage_worth_fixing_rules_and_error_leakage() -> None:
    idor = triage_finding(
        {
            "rule_id": "IDOR-RESOURCE-ID",
            "severity": "high",
            "confidence": "possible",
            "verdict": "needs_manual_review",
            "location": "supabase/functions/get-invoice/index.ts:42",
            "line_numbers": [42],
            "evidence": "pattern_match",
        }
    )
    assert idor["bucket"] == "worth_fixing"
    assert idor["verify_first"] == (
        "Does this function verify the signed-in user and authorize access to the requested record?"
    )

    edge_auth = triage_finding(
        {
            "rule_id": "DENO-SERVICE-ROLE-NO-AUTH",
            "severity": "high",
            "confidence": "possible",
            "verdict": "needs_manual_review",
            "location": "supabase/functions/admin-sync/index.ts",
        }
    )
    assert edge_auth["bucket"] == "worth_fixing"

    err_leak = triage_finding(
        {
            "rule_id": "VERBOSE-ERROR-EXPOSURE",
            "severity": "medium",
            "confidence": "possible",
            "verdict": "needs_manual_review",
            "location": "src/api/orders.ts",
            "remediation_before": "return res.status(500).json({ error: err.message });",
            "remediation_after": "return res.status(500).json({ error: 'Internal error' });",
        }
    )
    assert err_leak["bucket"] == "worth_fixing"
    assert "generic error message" in err_leak["verify_first"].casefold()
    assert "status code" in err_leak["verify_first"].casefold()
    assert err_leak["patch_safety"]["safe_to_apply_blindly"] is False

    real_secret = triage_finding(
        {
            "rule_id": "HARDCODED-CREDENTIAL",
            "severity": "high",
            "confidence": "likely",
            "verdict": "confirmed",
            "location": "src/billing/client.py",
            "code_excerpt": "API_SECRET = '" + "live_" + "9876543210abcdef" + "_prod'",
        }
    )
    assert real_secret["bucket"] == "worth_fixing"
    assert real_secret["patch_safety"]["safe_to_apply_blindly"] is False


def test_assessment_projection_downgrades_weak_high_and_invalid_verdict() -> None:
    finding = {
        "rule_id": "CUSTOM-RULE",
        "severity": "critical",
        "confidence": "possible",
        "verdict": "likely",
        "location": "src/handler.py",
        "title": "Unsafe handler",
        "description": "Unverified sink.",
    }
    result = triage_finding(finding)
    assert result["severity"] == "medium"
    assert result["confidence"] == "possible"
    assert result["verdict"] == "lead"
    assert result["bucket"] != "worth_fixing"
    assert result["original"] == {
        "severity": "critical",
        "confidence": "possible",
        "verdict": "likely",
    }
    assert result["headline"] == "Unsafe handler"
    assert result["why_it_matters"] == "Unverified sink."
    assert result["fix_steps"]
    assert result["verify_steps"]
    assert result["effort"] in {"S", "M", "L"}


def test_rule_specific_triage_tuning_for_csrf_service_role_and_debuggable() -> None:
    for rule_id in ("CSRF-DISABLED", "SUPABASE-SERVICE-ROLE-CLIENT"):
        result = triage_finding(
            {
                "rule_id": rule_id,
                "severity": "medium",
                "confidence": "likely",
                "verdict": "likely",
                "location": "src/server.ts",
            }
        )
        assert result["bucket"] == "verify_before_changing"

    release_debuggable = triage_finding(
        {
            "rule_id": "ANDROID-DEBUGGABLE",
            "severity": "medium",
            "confidence": "confirmed",
            "verdict": "confirmed",
            "location": "android/app/src/main/AndroidManifest.xml",
        }
    )
    assert release_debuggable["bucket"] == "worth_fixing"
    debug_debuggable = triage_finding(
        {
            "rule_id": "ANDROID-DEBUGGABLE",
            "severity": "info",
            "confidence": "confirmed",
            "verdict": "confirmed",
            "location": "android/app/src/debug/AndroidManifest.xml",
        }
    )
    assert debug_debuggable["bucket"] == "probably_low_risk"


def test_assessment_report_groups_locations_and_renders_concise_sections() -> None:
    findings = [
        {
            "rule_id": "API-AUTH-MISSING",
            "title": "sos-monitor returns internal error text to clients",
            "description": "The production handler returns internal error text.",
            "severity": "medium",
            "confidence": "likely",
            "verdict": "likely",
            "location": "supabase/functions/sos-monitor/index.ts:20",
            "line_numbers": [20],
        },
        {
            "rule_id": "API-AUTH-MISSING",
            "title": "sos-monitor returns internal error text to clients",
            "description": "The production handler returns internal error text.",
            "severity": "medium",
            "confidence": "likely",
            "verdict": "likely",
            "location": "supabase/functions/sos-monitor/index.ts:44",
            "line_numbers": [44],
        },
        {
            "rule_id": "IDOR-RESOURCE-ID",
            "title": "Resource ID is not authorized",
            "description": "A requested row is used without an ownership check.",
            "severity": "medium",
            "confidence": "likely",
            "verdict": "likely",
            "location": "src/api/orders.ts:20",
            "line_numbers": [20],
        },
        {
            "rule_id": "REQUEST-NO-SCHEMA",
            "title": "Unvalidated request reaches the database",
            "description": "The request body reaches a database sink.",
            "severity": "medium",
            "confidence": "possible",
            "verdict": "lead",
            "location": "src/api/orders.ts:20",
            "line_numbers": [20],
        },
    ]
    report = build_assessment_report(findings)
    partition = report["triage_partition"]
    assert partition["unfiltered_findings"] == len(findings)
    assert partition["partition_total"] == len(findings)
    assert sum(partition["by_bucket"].values()) == len(findings)
    audit = report["suppression_audit"]
    assert audit["demoted_findings"] == (
        partition["by_bucket"].get("verify_before_changing", 0)
        + partition["by_bucket"].get("probably_low_risk", 0)
    )
    assert all(
        row["reason_code"] and row["rule_id"] and row["path_pattern"] and row["count"] > 0
        for row in audit["by_reason_rule_path"]
    )
    assert len(report["fix_list"]) == 2
    function_group = next(item for item in report["fix_list"] if item["edge_function"])
    overlap_group = next(item for item in report["fix_list"] if not item["edge_function"])
    assert function_group["edge_function"] == "sos-monitor"
    assert len(function_group["locations"]) == 2
    assert overlap_group["also_matched"] == ["REQUEST-NO-SCHEMA"]
    assert all(
        problem["why_it_matters"] and problem["fix_steps"] and problem["verify_steps"]
        for problem in function_group["problems"]
    )
    markdown = render_assessment_report_markdown(report)
    assert markdown.count(HONEST_SCOPE_STATEMENT) == 1
    assert "sos-monitor returns internal error text to clients" in markdown
    assert "Where: supabase/functions/sos-monitor/index.ts:20" in markdown
    assert "## Triage audit" in markdown
    assert "Original findings: 4; partitioned findings: 4;" in markdown


def test_assessment_report_deduplicates_same_rule_across_files_and_lints_prose() -> None:
    report = build_assessment_report(
        [
            {
                "rule_id": "API-AUTH-MISSING",
                "title": "API route has no visible caller check",
                "description": "Static first-pass evidence only. Requires review.",
                "severity": "medium",
                "confidence": "possible",
                "verdict": "lead",
                "location": "src/one.ts:4",
                "line_numbers": [4],
            },
            {
                "rule_id": "API-AUTH-MISSING",
                "title": "API route has no visible caller check",
                "description": "Static first-pass evidence only. Requires review.",
                "severity": "medium",
                "confidence": "possible",
                "verdict": "lead",
                "location": "src/two.ts:9",
                "line_numbers": [9],
            },
        ]
    )
    assert len(report["fix_list"]) == 1
    assert len(report["fix_list"][0]["locations"]) == 2
    markdown = render_assessment_report_markdown(report)
    normalized_sentences = [
        re.sub(r"\s+", " ", item.strip().casefold())
        for item in re.split(r"(?<=[.!?])\s+", markdown)
        if item.strip()
    ]
    assert len(normalized_sentences) == len(set(normalized_sentences))
    assert "requires review" not in markdown.casefold()
    assert "static first-pass evidence only" not in markdown.casefold()
    assert "Confidence is possible" in markdown
    assert "Problem (worth_fixing)" not in markdown
    assert "Problem (verify_before_changing)" not in markdown
    assert "verdict" not in markdown.casefold()


def test_report_keeps_each_grouped_problem_and_renders_low_risk_locations() -> None:
    findings = [
        {
            "rule_id": "API-AUTH-MISSING",
            "title": "Submit handler has no visible caller check",
            "description": "The function uses privileged access without a visible caller check.",
            "remediation": (
                "Verify the caller JWT and authorize the operation before privileged access."
            ),
            "verification_step": "Call the handler without a JWT and assert it returns 401.",
            "severity": "medium",
            "confidence": "possible",
            "verdict": "lead",
            "location": "supabase/functions/submit/index.ts:10",
            "line_numbers": [10],
        },
        {
            "rule_id": "VERBOSE-ERROR-EXPOSURE",
            "title": "Submit handler returns internal error details",
            "description": "An error object may expose implementation details to callers.",
            "remediation": (
                "Return a generic client error and log redacted diagnostics server-side."
            ),
            "verification_step": (
                "Assert the response hides error details and logs remain redacted."
            ),
            "severity": "medium",
            "confidence": "likely",
            "verdict": "likely",
            "location": "supabase/functions/submit/index.ts:30",
            "line_numbers": [30],
        },
        {
            "rule_id": "SUPABASE-TABLE-SERVICE-ROLE-INFO",
            "title": "Submit function uses service role for table access",
            "description": "A service-role table access pattern was observed.",
            "remediation": "Review the service-role use and keep privileged access server-side.",
            "verification_step": (
                "Confirm the function authenticates callers before privileged access."
            ),
            "severity": "info",
            "confidence": "likely",
            "verdict": "confirmed",
            "location": "supabase/functions/submit/index.ts:40",
            "line_numbers": [40],
        },
        {
            "rule_id": "API-AUTH-MISSING",
            "title": "Route has no visible caller check",
            "description": "A protected route needs an authorization check.",
            "remediation": "Require authentication and authorization before protected access.",
            "severity": "medium",
            "confidence": "likely",
            "verdict": "likely",
            "location": "src/route.ts:20",
            "line_numbers": [20],
        },
        {
            "rule_id": "REQUEST-NO-SCHEMA",
            "title": "Route reads unvalidated request data",
            "description": "Request data reaches the route without a visible schema.",
            "remediation": (
                "Validate request fields with a strict server-side schema and size limits."
            ),
            "severity": "medium",
            "confidence": "possible",
            "verdict": "lead",
            "location": "src/route.ts:20",
            "line_numbers": [20],
        },
    ]
    report = build_assessment_report(findings)
    function_group = next(item for item in report["fix_list"] if item["edge_function"])
    grouped_rules = {problem["rule_id"] for problem in function_group["problems"]}
    assert grouped_rules == {
        "API-AUTH-MISSING",
        "VERBOSE-ERROR-EXPOSURE",
    }
    assert len(report["no_action_needed"]) == 1
    assert report["no_action_needed"][0]["locations"] == [
        {"file": "supabase/functions/submit/index.ts", "line_numbers": [40]}
    ]
    overlap_group = next(item for item in report["fix_list"] if not item["edge_function"])
    assert overlap_group["also_matched"] == ["REQUEST-NO-SCHEMA"]
    assert overlap_group["rule_id"] not in overlap_group["also_matched"]
    markdown = render_assessment_report_markdown(report)
    assert "Submit handler has no visible caller check" in markdown
    assert "Submit handler returns internal error details" in markdown
    assert "Return a generic client error and log redacted diagnostics server-side." in markdown
    assert "Assert the response hides error details and logs remain redacted." in markdown
    assert "Low risk and suppressed (1 items, by reason)" in markdown
    assert "Problem (probably_low_risk)" not in markdown
    assert "Fix these first" in markdown
    assert "Verify before changing" in markdown
    assert "Confidence is" in markdown
    assert "supabase/functions/submit/index.ts:40" in markdown
    assert "src/route.ts:20:20" not in markdown
    assert "(also matched: REQUEST-NO-SCHEMA)" in markdown
    assert "(also matched: API-AUTH-MISSING, REQUEST-NO-SCHEMA)" not in markdown
    assert "Apply the smallest change that addresses the observed behavior" not in markdown
    assert "Use a verified application-specific value" not in markdown
    assert "Apply a context-appropriate change" not in markdown


def test_low_risk_report_count_includes_findings_grouped_across_files() -> None:
    findings = [
        {
            "rule_id": "SUPABASE-POLICY-SERVICE-ROLE-INFO",
            "title": "Informational service role policy note",
            "description": "Policy metadata is present.",
            "severity": "info",
            "confidence": "informational",
            "verdict": "lead",
            "location": f"supabase/migrations/policy-{index}.sql:{index}",
            "line_numbers": [index],
        }
        for index in range(1, 4)
    ]

    report = build_assessment_report(findings)

    assert len(report["no_action_needed"]) == 1
    item = report["no_action_needed"][0]
    assert item["count"] == 3
    assert len(item["locations"]) == 3


def test_every_builtin_rule_has_rule_specific_fix_and_verification_text() -> None:
    from chinescan.core.triage import RULE_TRIAGE_INVENTORY

    scanner_rule_ids = {rule.rule_id for rule in RULES}
    scanner_rule_ids.update(RULE_TRIAGE_INVENTORY)
    scanner_rule_ids.update(
        {
            "ENV-FILE-PRESENT",
            "UNPINNED-DEPENDENCY",
            "UPLOAD-CONTROLS-OBSERVED",
            "SUPABASE-POLICY-SERVICE-ROLE-INFO",
            "SUPABASE-TABLE-SERVICE-ROLE-INFO",
            "DENO-SERVICE-ROLE-NO-AUTH",
            "OFFLINE-ADVISORY-TEST-ONLY",
        }
    )
    banned_fallbacks = (
        "Apply the smallest change that addresses the observed behavior.",
        "Use a verified application-specific value and preserve the existing control flow.",
        "Apply a context-appropriate change.",
        "Inspect the matched",
        "Add a regression test proving",
    )
    for rule_id in sorted(scanner_rule_ids):
        assessment = triage_finding(
            {
                "rule_id": rule_id,
                "severity": "medium",
                "confidence": "likely",
                "verdict": "likely",
                "location": "src/handler.ts:12",
            }
        )
        assert assessment["fix_steps"] and assessment["fix_steps"][0].strip(), rule_id
        assert assessment["verify_steps"] and assessment["verify_steps"][0].strip(), rule_id
        assert not any(
            banned.casefold() in " ".join(assessment["fix_steps"]).casefold()
            for banned in banned_fallbacks
        ), rule_id
        assert not any(
            banned.casefold() in " ".join(assessment["verify_steps"]).casefold()
            for banned in banned_fallbacks
        ), rule_id


def test_supabase_controls_inventory_uses_observed_or_verify_language() -> None:
    inventory = build_supabase_controls_inventory(
        {
            "supabase/functions/submit/index.ts": (
                "const auth = req.headers.get('Authorization');\n"
                "const user = await supabase.auth.getUser(token);\n"
                "query.eq('user_id', user.id);\n"
                "if (bytes.length > maxBytes) throw new Error('too large');\n"
                "rateLimit(user.id);\n"
                "corsHeaders['Access-Control-Allow-Origin'] = origin;\n"
                "return new Response('Request failed', { status: 500 });"
            )
        },
        "[functions.submit]\nverify_jwt = false\n",
    )
    assert len(inventory) == 1
    controls = inventory[0]["controls"]
    assert controls["Caller authentication"].startswith("observed by static patterns:")
    assert controls["Ownership or access check"].startswith("observed by static patterns:")
    assert controls["Request body size cap"].startswith("observed by static patterns:")
    assert controls["Rate limiting"].startswith("observed by static patterns:")
    assert controls["CORS"].startswith("observed by static patterns:")
    assert controls["Generic error response"].startswith("observed by static patterns:")
    assert controls["verify_jwt (supabase/config.toml)"] == "observed by static patterns: false"

    no_signals = build_supabase_controls_inventory(
        {"supabase/functions/read/index.ts": "Deno.serve(() => new Response('ok'));"}
    )[0]
    assert all(
        "not observed by static analysis; verify" in value
        for value in no_signals["controls"].values()
    )


def test_extract_group_key_for_edge_functions_and_regular_files() -> None:
    edge = extract_group_key({"location": "supabase/functions/create-checkout/index.ts"})
    assert edge == {
        "file": "supabase/functions/create-checkout/index.ts",
        "edge_function": "create-checkout",
    }
    shared = extract_group_key({"location": "supabase/functions/_shared/auth.ts"})
    assert shared == {"file": "supabase/functions/_shared/auth.ts", "edge_function": ""}


def test_api_finding_summary_and_detail_include_non_persisted_triage(tmp_path) -> None:
    db_path = tmp_path / "triage_api.sqlite3"
    creds_path = tmp_path / "private" / "operator.json"
    create_operator(creds_path, "triage@example.test", "safe local password")
    os.environ["CHINESCAN_OPERATOR_CREDENTIAL_FILE"] = str(creds_path)
    setup = create_app(db_path, creds_path, serve_frontend=False)
    repo = setup.state.repository
    OrganizationService(repo).ensure_operator(
        operator_email(creds_path),
        operator_auth_epoch(creds_path),
        operator_identity_id(creds_path),
    )
    repo.bind_local_operator_context()
    finding = Finding(
        finding_id="f-triage-1",
        title="Internal error details exposed",
        description="Handler returns raw error message.",
        severity=Severity.MEDIUM,
        fingerprint="fp-triage-1",
        category=FindingCategory.SAST,
        confidence=Confidence.POSSIBLE,
        verdict=FindingVerdict.LEAD,
        scanner="builtin-code",
        rule_id="VERBOSE-ERROR-EXPOSURE",
        location="supabase/functions/create-order/index.ts",
        remediation_before="return Response.json({ error: err.message }, { status: 500 })",
        remediation_after="return Response.json({ error: 'Request failed' }, { status: 500 })",
    )
    repo.save("finding", finding.finding_id, finding.model_dump(mode="json"))
    repo.close()

    app = create_app(db_path, creds_path, serve_frontend=False)
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    login = client.post(
        "/api/auth/login",
        json={"email": "triage@example.test", "password": "safe local password"},
        headers={"Origin": "http://127.0.0.1"},
    )
    assert login.status_code == 200
    headers = {"Origin": "http://127.0.0.1", "X-CSRF-Token": login.json()["csrf_token"]}

    listing = client.get("/api/findings", headers=headers)
    assert listing.status_code == 200
    item = listing.json()["items"][0]
    assert item["triage"]["bucket"] == "verify_before_changing"
    assert item["assessment"]["headline"] == "Internal error details exposed"
    assert item["assessment"]["bucket"] == "verify_before_changing"
    assert item["triage"]["edge_function"] == "create-order"
    assert item["triage"]["patch_safety"]["safe_to_apply_blindly"] is False

    detail = client.get(f"/api/findings/{finding.finding_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["triage"]["bucket"] == "verify_before_changing"
    assert detail.json()["assessment"]["verify_steps"]
    assert "status code" in detail.json()["triage"]["verify_first"].casefold()

    # Stored finding record was never mutated with triage fields.
    app.state.repository.bind_local_operator_context()
    stored = app.state.repository.get("finding", finding.finding_id)
    assert stored is not None
    assert "triage" not in stored
    assert stored["finding_id"] == finding.finding_id
    app.state.repository.close()


def test_detect_project_collects_framework_hints_additively(tmp_path) -> None:
    (tmp_path / "pubspec.yaml").write_text("name: sample_app\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"next": "15.0.0"}}), encoding="utf-8"
    )
    (tmp_path / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
    android_dir = tmp_path / "android" / "app" / "src" / "main"
    android_dir.mkdir(parents=True)
    (android_dir / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
    supabase_dir = tmp_path / "supabase" / "functions" / "hello"
    supabase_dir.mkdir(parents=True)
    (tmp_path / "supabase" / "config.toml").write_text("project_id = 'demo'\n", encoding="utf-8")
    (supabase_dir / "index.ts").write_text("export {};\n", encoding="utf-8")

    profile = detect_project(tmp_path)
    assert "python" in profile.kinds
    assert "node" in profile.kinds
    assert set(profile.framework_hints) >= {
        "android",
        "fastapi",
        "flutter",
        "nextjs",
        "node",
        "python",
        "supabase",
    }


def test_inferred_framework_hints_and_not_covered_checklist() -> None:
    hints, inferred = infer_framework_hints(
        ["node"],
        {"examined": {"files_scanned": 3}},
        [
            {"rule_id": "DART-SENSITIVE-LOGGING", "location": "lib/main.dart"},
            {"rule_id": "ANDROID-ALLOW-BACKUP", "location": "android/AndroidManifest.xml"},
            {"rule_id": "DENO-SERVICE-ROLE-NO-AUTH", "location": "supabase/functions/fn/index.ts"},
        ],
    )
    assert inferred is True
    assert set(hints) == {"android", "flutter", "node", "supabase"}

    checklist = not_covered_checklist([*hints, "fastapi"], inferred=inferred)
    commands = [cmd for item in checklist for cmd in item["commands"]]
    notes = " ".join(item["note"] for item in checklist)
    assert "git ls-files -ci --exclude-standard" in commands
    assert "gitleaks git ." in commands
    assert "rotated" in notes
    assert "flutter pub outdated" in commands
    assert "npm audit" in commands
    assert "pip-audit" in commands
    assert "select tablename, rowsecurity from pg_tables where schemaname = 'public';" in commands
    assert (
        "select tablename, policyname, roles, cmd, qual, with_check "
        "from pg_policies where schemaname = 'public';"
    ) in commands
    assert "rowsecurity = false" in notes


def test_scan_detail_includes_scope_statement_hints_and_not_covered(tmp_path) -> None:
    db_path = tmp_path / "scan_triage_api.sqlite3"
    creds_path = tmp_path / "private" / "operator.json"
    create_operator(creds_path, "scan@example.test", "safe local password")
    os.environ["CHINESCAN_OPERATOR_CREDENTIAL_FILE"] = str(creds_path)
    setup = create_app(db_path, creds_path, serve_frontend=False)
    repo = setup.state.repository
    OrganizationService(repo).ensure_operator(
        operator_email(creds_path),
        operator_auth_epoch(creds_path),
        operator_identity_id(creds_path),
    )
    repo.bind_local_operator_context()

    finding = Finding(
        finding_id="f-scan-1",
        title="Permissive RLS",
        description="Policy allows all.",
        severity=Severity.HIGH,
        fingerprint="fp-scan-1",
        category=FindingCategory.SAST,
        confidence=Confidence.CONFIRMED,
        verdict=FindingVerdict.CONFIRMED,
        scanner="builtin-code",
        rule_id="SUPABASE-POLICY-PERMISSIVE",
        location="supabase/migrations/001.sql",
    )
    repo.save("finding", finding.finding_id, finding.model_dump(mode="json"))
    now = datetime.now(UTC)
    scan = Scan(
        scan_id="scan-triage-1",
        target_id="target-1",
        scanner="builtin-code",
        started_at=now,
        finished_at=now,
        status="complete",
        project_types=["node"],
        finding_ids=[finding.finding_id],
        coverage=CoverageReport(
            examined={"files_scanned": 1}, framework_hints=["supabase", "nextjs"]
        ),
    )
    repo.save("scan", scan.scan_id, scan.model_dump(mode="json"))
    repo.close()

    app = create_app(db_path, creds_path, serve_frontend=False)
    client = TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    login = client.post(
        "/api/auth/login",
        json={"email": "scan@example.test", "password": "safe local password"},
        headers={"Origin": "http://127.0.0.1"},
    )
    headers = {"Origin": "http://127.0.0.1", "X-CSRF-Token": login.json()["csrf_token"]}

    detail = client.get(f"/api/scans/{scan.scan_id}", headers=headers)
    assert detail.status_code == 200
    body = detail.json()
    assert body["scope_statement"] == HONEST_SCOPE_STATEMENT
    assert body["framework_hints"] == ["nextjs", "supabase"]
    assert body["framework_hints_inferred"] is False
    assert body["triage_summary"]["verify_before_changing"] == 1
    assert body["triage_summary"]["not_covered"] == len(body["not_covered"])
    assert any("gitleaks git ." in item["commands"] for item in body["not_covered"])
    assert body["assessment_report"]["fix_list"] == []
    assert body["assessment_report"]["check_before_changing"]
    markdown = client.get(f"/api/scans/{scan.scan_id}/assessment-report.md", headers=headers)
    assert markdown.status_code == 200
    assert "## Fix these first" in markdown.text
    assert "## Verify before changing" in markdown.text
    assert markdown.text.count(HONEST_SCOPE_STATEMENT) == 1
    app.state.repository.close()


def test_demoted_non_production_finding_appears_only_in_low_risk_section() -> None:
    findings = [
        {
            "rule_id": "SILENT-CATCH",
            "title": "Exception silently discarded",
            "description": "Empty catch block discards an exception.",
            "severity": "medium",
            "confidence": "possible",
            "verdict": "lead",
            "location": "src/lib/loader.ts:14",
            "line_numbers": [14],
        },
        {
            "rule_id": "SILENT-CATCH",
            "title": "Exception silently discarded",
            "description": "Empty catch block discards an exception.",
            "severity": "medium",
            "confidence": "possible",
            "verdict": "lead",
            "location": "scripts/smoke/check-deployment.mjs:92",
            "line_numbers": [92],
        },
        {
            "rule_id": "API-AUTH-MISSING",
            "title": "API route has no visible caller check",
            "description": "Route accesses data without a visible caller check.",
            "severity": "medium",
            "confidence": "likely",
            "verdict": "likely",
            "location": "src/routes/api/orders/+server.ts:20",
            "line_numbers": [20],
        },
        {
            "rule_id": "API-AUTH-MISSING",
            "title": "API route has no visible caller check",
            "description": "Route accesses data without a visible caller check.",
            "severity": "medium",
            "confidence": "likely",
            "verdict": "likely",
            "location": "scripts/smoke/seed-orders.mjs:8",
            "line_numbers": [8],
        },
    ]

    report = build_assessment_report(findings)

    fix_locations = [
        loc["file"]
        for item in report["fix_list"]
        for problem in item["problems"]
        for loc in problem["locations"]
    ]
    check_locations = [
        loc["file"]
        for item in report["check_before_changing"]
        for problem in item["problems"]
        for loc in problem["locations"]
    ]
    low_risk_locations = [
        loc["file"]
        for item in report["no_action_needed"]
        for loc in item["locations"]
    ]

    assert fix_locations == ["src/routes/api/orders/+server.ts"]
    assert check_locations == ["src/lib/loader.ts"]
    assert sorted(low_risk_locations) == [
        "scripts/smoke/check-deployment.mjs",
        "scripts/smoke/seed-orders.mjs",
    ]

    assert report["fix_list"][0]["severity"] == "medium"
    assert report["fix_list"][0]["headline"] == "API route has no visible caller check"
    assert report["fix_list"][0]["locations"] == [
        {"file": "src/routes/api/orders/+server.ts", "line_numbers": [20]}
    ]
    assert report["check_before_changing"][0]["severity"] == "medium"
    assert report["check_before_changing"][0]["headline"] == "Exception silently discarded"
    assert report["check_before_changing"][0]["locations"] == [
        {"file": "src/lib/loader.ts", "line_numbers": [14]}
    ]
    low_by_rule = {item["rule_id"]: item for item in report["no_action_needed"]}
    assert low_by_rule["API-AUTH-MISSING"]["headline"] == "API route has no visible caller check"
    assert low_by_rule["API-AUTH-MISSING"]["locations"] == [
        {"file": "scripts/smoke/seed-orders.mjs", "line_numbers": [8]}
    ]
    assert low_by_rule["SILENT-CATCH"]["headline"] == "Exception silently discarded"
    assert low_by_rule["SILENT-CATCH"]["locations"] == [
        {"file": "scripts/smoke/check-deployment.mjs", "line_numbers": [92]}
    ]

    fix_count = sum(
        problem["count"] for item in report["fix_list"] for problem in item["problems"]
    )
    check_count = sum(
        problem["count"]
        for item in report["check_before_changing"]
        for problem in item["problems"]
    )
    low_count = report["low_risk_summary"]["items"]
    by_bucket = report["triage_partition"]["by_bucket"]
    assert fix_count == by_bucket.get("worth_fixing", 0)
    assert check_count == by_bucket.get("verify_before_changing", 0)
    assert low_count == by_bucket.get("probably_low_risk", 0)
    assert check_count + low_count == report["suppression_audit"]["demoted_findings"]

    markdown = render_assessment_report_markdown(report)
    assert "Low risk and suppressed (2 items, by reason)" in markdown
    assert "Original findings: 4; partitioned findings: 4; demoted findings: 3." in markdown
    assert markdown.count("scripts/smoke/check-deployment.mjs:92") == 1
    assert markdown.count("scripts/smoke/seed-orders.mjs:8") == 1


def test_empty_supabase_controls_heading_is_omitted_from_markdown() -> None:
    report = build_assessment_report(
        [
            {
                "rule_id": "SILENT-CATCH",
                "title": "Exception silently discarded",
                "description": "Empty catch block discards an exception.",
                "severity": "medium",
                "confidence": "possible",
                "verdict": "lead",
                "location": "src/routes/+page.server.ts:12",
                "line_numbers": [12],
            }
        ],
        controls_inventory=[],
    )
    markdown = render_assessment_report_markdown(report)
    assert "## SUPABASE EDGE FUNCTION CONTROLS" not in markdown


def test_not_covered_node_audit_names_nextjs_only_when_detected() -> None:
    hints, _ = infer_framework_hints(
        ["node"],
        {"examined": {"files_scanned": 1}},
        [
            {
                "rule_id": "VERBOSE-ERROR-EXPOSURE",
                "location": "src/routes/+page.server.ts:12",
            }
        ],
    )
    assert "nextjs" not in hints
    node_only = not_covered_checklist(hints, inferred=True)
    node_item = next(item for item in node_only if item["id"] == "node-audit")
    assert node_item["title"] == "Audit Node.js dependencies"
    assert "Next.js" not in node_item["title"]

    with_nextjs = not_covered_checklist(["node", "nextjs"], inferred=False)
    nextjs_item = next(item for item in with_nextjs if item["id"] == "node-audit")
    assert nextjs_item["title"] == "Audit Node.js / Next.js dependencies"
