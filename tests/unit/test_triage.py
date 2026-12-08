"""Unit and API tests for deterministic Code Assessment finding triage."""

from __future__ import annotations

import os

from fastapi.testclient import TestClient

from chinescan.core.models.common import (
    Confidence,
    FindingCategory,
    FindingVerdict,
    Severity,
)
from chinescan.core.models.finding import Finding
from chinescan.core.organizations import OrganizationService
from chinescan.core.triage import extract_group_key, triage_finding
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
                "rule_id": "HARDCODED-CREDENTIAL",
                "severity": "high",
                "confidence": "high",
                "verdict": "confirmed",
                "location": path,
            }
        )
        assert result["bucket"] == "probably_low_risk", path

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
        "STRIPE_KEY = 'sk_test_1234567890abcdef'",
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
            "location": "supabase/functions/get-invoice/index.ts",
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
            "confidence": "high",
            "verdict": "confirmed",
            "location": "src/billing/client.py",
            "code_excerpt": "API_SECRET = 'live_9876543210abcdef_prod'",
        }
    )
    assert real_secret["bucket"] == "worth_fixing"
    assert real_secret["patch_safety"]["safe_to_apply_blindly"] is False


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
    assert item["triage"]["bucket"] == "worth_fixing"
    assert item["triage"]["edge_function"] == "create-order"
    assert item["triage"]["patch_safety"]["safe_to_apply_blindly"] is False

    detail = client.get(f"/api/findings/{finding.finding_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["triage"]["bucket"] == "worth_fixing"
    assert "status code" in detail.json()["triage"]["verify_first"].casefold()

    # Stored finding record was never mutated with triage fields.
    app.state.repository.bind_local_operator_context()
    stored = app.state.repository.get("finding", finding.finding_id)
    assert stored is not None
    assert "triage" not in stored
    assert stored["finding_id"] == finding.finding_id
    app.state.repository.close()
