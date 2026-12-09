"""Pure, non-persisted triage projection for Code Assessment findings."""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from functools import lru_cache
from typing import Any, Literal

logger = logging.getLogger(__name__)

HONEST_SCOPE_STATEMENT = (
    "No critical findings does not mean the application is secure. This scan only covered the "
    "files provided and its built-in rules; server-side authorization, row-level security, "
    "deployed configuration and dependencies were not verified."
)

TriageBucket = Literal["worth_fixing", "verify_before_changing", "probably_low_risk"]

_NON_PROD_PATH_SEGMENTS = {
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "fixture",
    "fixtures",
    "example",
    "examples",
    "sample",
    "samples",
    "vendor",
    "third_party",
    "third-party",
    "node_modules",
    "debug",
    "qa",
    "scripts",
    "script",
    "tools",
    "tool",
    "docs",
    "doc",
    "dist",
    "build",
    "out",
    "coverage",
    "target",
    "__generated__",
    "generated",
}

_TEST_FILENAME_RE = re.compile(
    r"(^test_.*|_test\.py|\.test\.[jt]sx?|\.spec\.[jt]sx?)$",
    re.IGNORECASE,
)

_PLACEHOLDER_PATTERNS = (
    re.compile(r"\bexample\.(?:com|org|net|test|invalid)\b", re.IGNORECASE),
    re.compile(r"\b[a-z0-9-]+\.(?:invalid|test)\b", re.IGNORECASE),
    re.compile(r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0)\b", re.IGNORECASE),
    re.compile(r"\b(?:changeme|replace[_-]?me|dummy|mock[_-]?key|fake[_-]?key)\b", re.IGNORECASE),
    re.compile(r"\byour[-_][a-z0-9_-]*[-_]here\b", re.IGNORECASE),
    re.compile(r"\b(?:sk|pk)_test_[0-9a-zA-Z]{8,}\b"),
)

_REMEDIATION_PLACEHOLDER_RE = re.compile(
    r"(example\.(?:com|org|net|test|invalid)|\.invalid\b|your\.[a-z0-9_.-]+|"
    r"your[-_][a-z0-9_-]+|changeme|<[a-z0-9_-]+>)",
    re.IGNORECASE,
)
_ASSESSMENT_FILLER_RE = re.compile(
    r"\b(?:requires review|static first-pass evidence only)\b", re.IGNORECASE
)

_PUBLIC_KEY_HINTS = (
    "anon_key",
    "anon key",
    "supabase_anon",
    "next_public_supabase_anon_key",
    "publishable_key",
    "firebase",
    "aiza",
)

# Rule inventories mapped to deterministic triage behavior.
_INTENT_DEPENDENT_RULES: dict[str, str] = {
    "ANDROID-EXPORTED-NO-PERMISSION": (
        "Is this component intentionally exported (such as a launcher activity or public deep "
        "link), or should android:exported be false / gated by a signature permission?"
    ),
    "ANDROID-BROAD-INTENT-FILTER": (
        "Set android:host to a domain you own and verify the app link with Digital Asset Links."
    ),
    "ANDROID-CLEARTEXT-TRAFFIC": (
        "Is cleartext HTTP required for any external endpoint, or can usesCleartextTraffic be "
        "disabled in release manifests and scoped in network_security_config.xml?"
    ),
    "ANDROID-ALLOW-BACKUP": (
        "Does the app store sensitive local state that must be excluded from ADB/cloud backups?"
    ),
    "ANDROID-DEBUGGABLE": (
        "Is android:debuggable=true restricted to debug build variants, or can it reach a "
        "release APK?"
    ),
    "CSRF-DISABLED": (
        "Verify the route's authentication mode and confirm state changes cannot be triggered "
        "through ambient browser credentials."
    ),
    "SUPABASE-SERVICE-ROLE-CLIENT": (
        "Confirm where the service-role value is used and whether the function authenticates and "
        "authorizes each caller."
    ),
    "FIREBASE-API-KEY-INFO": (
        "Are API restrictions (enabled Firebase APIs) and app/bundle/referrer restrictions "
        "enforced in the Firebase/Google Cloud console?"
    ),
    "CORS-WILDCARD-CREDENTIALS": (
        "Which exact trusted origins need credentialed cross-origin requests?"
    ),
    "JWT-NO-EXPIRY": (
        "What maximum token lifetime (exp) and refresh policy should apply to this token?"
    ),
    "COOKIE-FLAGS": (
        "Does client JavaScript need to read this cookie, or should HttpOnly, Secure, and SameSite "
        "all be enforced?"
    ),
    "MISSING-SECURITY-HEADERS": (
        "Which CSP, HSTS, and framing headers are set at the edge/reverse proxy versus the app?"
    ),
    "OPEN-REDIRECT": (
        "Is the redirect destination validated against an explicit allowlist of same-origin paths "
        "or trusted hosts?"
    ),
    "EMPTY-CATCH": (
        "Should this failure be logged, surfaced to the caller, or intentionally ignored?"
    ),
    "SWALLOWED-PROMISE": (
        "What error handling or logging should run when this asynchronous operation rejects?"
    ),
    "ASYNC-ROUTE-ERROR": (
        "Does the framework or an outer error middleware catch rejections from this async handler?"
    ),
    "SENSITIVE-CONSOLE-LOG": (
        "Are tokens, secrets, or PII redacted before writing to logs or console?"
    ),
    "SECURITY-TODO": (
        "Is the security control tracked by this TODO already implemented elsewhere?"
    ),
    "UNPINNED-DEPENDENCY": (
        "Is this dependency pinned in a lockfile (package-lock.json, uv.lock, pubspec.lock)?"
    ),
    "ENV-FILE-PRESENT": (
        "Is this .env file tracked in git or excluded via .gitignore and limited to local dev?"
    ),
}

_API_AND_SUPABASE_WORTH_FIXING_QUESTIONS: dict[str, str] = {
    "API-AUTH-MISSING": (
        "Does this route or edge function verify the signed-in user before performing work?"
    ),
    "IDOR-RESOURCE-ID": (
        "Does this function verify the signed-in user and authorize access to the requested record?"
    ),
    "DENO-SERVICE-ROLE-NO-AUTH": (
        "Does this Supabase edge function verify the caller's JWT and role before using the "
        "service-role client?"
    ),
    "REQUEST-NO-SCHEMA": (
        "Are request body/query fields validated with a strict schema, type checks, and size "
        "bounds?"
    ),
    "LOGIN-NO-RATE-LIMIT": (
        "Is rate limiting or brute-force throttling enforced on this authentication or contact "
        "route?"
    ),
    "UPLOAD-NO-CHECKS": (
        "Are uploaded file size limits, MIME/content checks, and safe storage paths enforced?"
    ),
    "SUPABASE-MIGRATION-RLS": (
        "Is Row-Level Security enabled with explicit policies for every table created in this "
        "migration?"
    ),
    "SUPABASE-POLICY-PERMISSIVE": (
        "Does this RLS policy restrict rows to the authenticated owner/role instead of using true?"
    ),
    "JWT-ALG-NONE": (
        "Does JWT verification enforce an explicit allowlist of asymmetric or HMAC algorithms?"
    ),
}

_SECRET_RULES = {
    "HARDCODED-CREDENTIAL",
    "HARDCODED-SECRET-SHAPE",
    "CLIENT-COMPONENT-SECRET",
    "NEXT-PUBLIC-SECRET",
}

_HIGH_RISK_PRODUCTION_RULES = {
    "DYNAMIC-EVAL",
    "NODE-EXEC-INTERPOLATION",
    "PY-SHELL",
    "SQL-INJECTION",
    "NOSQL-OPERATOR-INJECTION",
    "PATH-TRAVERSAL",
    "XSS-DANGEROUS-HTML",
    "TLS-VERIFY-DISABLED",
    "SSRF-USER-URL",
    "DART-CERTIFICATE-CHECK-DISABLED",
    "DART-INSECURE-TOKEN-STORAGE",
    "DART-SENSITIVE-LOGGING",
}

_INFORMATIONAL_ONLY_RULES = {
    "UPLOAD-CONTROLS-OBSERVED",
    "SUPABASE-POLICY-SERVICE-ROLE-INFO",
    "SUPABASE-TABLE-SERVICE-ROLE-INFO",
}

_RULE_VERIFY_QUESTIONS: dict[str, str] = {
    **_INTENT_DEPENDENT_RULES,
    **_API_AND_SUPABASE_WORTH_FIXING_QUESTIONS,
    "VERBOSE-ERROR-EXPOSURE": (
        "Return a generic error message to the client and log the internal detail server-side, "
        "keeping the same HTTP status code."
    ),
    "HARDCODED-CREDENTIAL": (
        "Is this a real credential that must be rotated and moved to server-side environment "
        "configuration?"
    ),
    "HARDCODED-SECRET-SHAPE": (
        "Is this matched token a live secret that must be revoked and moved out of source control?"
    ),
    "CLIENT-COMPONENT-SECRET": (
        "Should this secret be moved to a server-only API route or server action?"
    ),
    "NEXT-PUBLIC-SECRET": (
        "Is this a private secret accidentally prefixed with NEXT_PUBLIC_, or an intentionally "
        "public client identifier?"
    ),
    "DYNAMIC-EVAL": "Pass untrusted text as data; assert it cannot execute as code.",
    "NODE-EXEC-INTERPOLATION": "Pass metacharacter input; assert no extra process launches.",
    "PY-SHELL": "Pass metacharacter input; assert a shell does not interpret it.",
    "SQL-INJECTION": "Submit SQL metacharacters; assert parameters preserve query structure.",
    "NOSQL-OPERATOR-INJECTION": "Submit operator input; assert it cannot change the query.",
    "PATH-TRAVERSAL": "Request parent paths; assert access stays in the allowed directory.",
    "XSS-DANGEROUS-HTML": "Render markup input; assert it stays text or is sanitized.",
    "CORS-WILDCARD-CREDENTIALS": "Send credentials from an unlisted origin; assert rejection.",
    "TLS-VERIFY-DISABLED": "Present an untrusted certificate; assert the client rejects it.",
    "SSRF-USER-URL": "Submit private and link-local URLs; assert the server rejects them.",
    "REQUEST-NO-SCHEMA": "Submit malformed fields; assert schema validation rejects them.",
    "SWALLOWED-PROMISE": "Reject the async operation; assert the caller receives a safe failure.",
    "ASYNC-ROUTE-ERROR": "Reject the handler; assert middleware returns a bounded response.",
    "SENSITIVE-CONSOLE-LOG": "Log synthetic sensitive data; assert the recorded value is redacted.",
    "SECURITY-TODO": "Resolve the stated control and add a regression test for it.",
    "DART-SENSITIVE-LOGGING": "Log synthetic token data; assert the recorded value is redacted.",
    "DART-INSECURE-TOKEN-STORAGE": "Store a token; verify ordinary preferences do not contain it.",
    "DART-CERTIFICATE-CHECK-DISABLED": "Present an untrusted certificate; assert Dart rejects it.",
    "ANDROID-ALLOW-BACKUP": "Inspect release backup rules; verify sensitive state is excluded.",
    "ANDROID-CLEARTEXT-TRAFFIC": "Inspect the release manifest; assert cleartext is disabled.",
    "ANDROID-DEBUGGABLE": "Inspect the release manifest; verify android:debuggable is false.",
    "ANDROID-EXPORTED-NO-PERMISSION": "Check merged manifest; confirm launcher and export intent.",
    "ANDROID-BROAD-INTENT-FILTER": "Check Digital Asset Links for owned host; reject others.",
    "SUPABASE-MIGRATION-RLS": "Apply the migration; verify each created table has RLS enabled.",
    "SUPABASE-POLICY-PERMISSIVE": "Test two users; verify each sees only authorized rows.",
    "DENO-SERVICE-ROLE-NO-AUTH": "Call without a JWT; verify rejection precedes privileged access.",
    "SUPABASE-TABLE-SERVICE-ROLE-INFO": "Verify auth runs before service-role table calls.",
    "SUPABASE-POLICY-SERVICE-ROLE-INFO": "Verify service-role use preserves row ownership checks.",
    "SUPABASE-SERVICE-ROLE-CLIENT": "Check the client bundle for service-role credentials.",
    "UPLOAD-CONTROLS-OBSERVED": "Test oversized and mismatched uploads; verify checks reject them.",
    "UNPINNED-DEPENDENCY": "Regenerate the lockfile; confirm it pins the intended version.",
    "ENV-FILE-PRESENT": "Check Git tracking; verify local environment files are excluded.",
}

RULE_TRIAGE_INVENTORY: dict[str, TriageBucket] = {
    **dict.fromkeys(_INTENT_DEPENDENT_RULES, "verify_before_changing"),
    **dict.fromkeys(_API_AND_SUPABASE_WORTH_FIXING_QUESTIONS, "worth_fixing"),
    **dict.fromkeys(_SECRET_RULES, "worth_fixing"),
    **dict.fromkeys(_HIGH_RISK_PRODUCTION_RULES, "worth_fixing"),
    **dict.fromkeys(_INFORMATIONAL_ONLY_RULES, "probably_low_risk"),
    "VERBOSE-ERROR-EXPOSURE": "worth_fixing",
}


def _classify_non_prod_path(path: str) -> str | None:
    if not path:
        return None
    normalized = path.replace("\\", "/").strip()
    parts = [part.casefold() for part in normalized.split("/") if part and part != "."]
    for part in parts[:-1]:
        if part in _NON_PROD_PATH_SEGMENTS:
            return part
    if parts:
        filename = parts[-1]
        if filename in _NON_PROD_PATH_SEGMENTS or _TEST_FILENAME_RE.search(filename):
            return filename
        if any(token in filename for token in (".fixture.", ".mock.", ".example.", ".sample.")):
            return filename
    return None


def _has_placeholder_evidence(*texts: str) -> bool:
    combined = "\n".join(text for text in texts if text)
    if not combined:
        return False
    return any(pattern.search(combined) for pattern in _PLACEHOLDER_PATTERNS)


def _assessment_text(value: str, fallback: str) -> str:
    cleaned = re.sub(r"\s+", " ", _ASSESSMENT_FILLER_RE.sub(" ", value)).strip()
    cleaned = re.sub(r"\bconfidence\b", "support", cleaned, flags=re.I)
    cleaned = re.sub(r"\bverdict\b", "result", cleaned, flags=re.I)
    return cleaned if re.search(r"\w", cleaned) else fallback


@lru_cache(maxsize=1)
def _builtin_rule_remediations() -> dict[str, str]:
    # The scanner's Rule table remains the canonical source for scanner guidance.
    from chinescan.core.orchestration.code_rules import RULES

    return {rule.rule_id: rule.remediation for rule in RULES if rule.remediation.strip()}


def _rule_specific_remediation(rule_id: str, supplied: str) -> str:
    if supplied.strip():
        return supplied
    if rule_id == "VERBOSE-ERROR-EXPOSURE":
        return "Return a generic client error and keep redacted diagnostics in server logs."
    if rule_id == "ANDROID-EXPORTED-NO-PERMISSION":
        return "Check whether this component must be public; keep launcher activities exported."
    if rule_id == "ANDROID-BROAD-INTENT-FILTER":
        return (
            "Set android:host to a domain you own and verify the app link with Digital Asset Links."
        )
    if rule_id == "DENO-SERVICE-ROLE-NO-AUTH":
        return (
            "Verify the caller JWT and authorize the requested operation before using "
            "service-role access."
        )
    supplemental = {
        "ENV-FILE-PRESENT": "Remove committed credentials; Git-ignore local environment files.",
        "SUPABASE-MIGRATION-RLS": "Enable RLS and add an access policy to each created table.",
        "SUPABASE-POLICY-PERMISSIVE": "Replace unrestricted predicates with owner or role checks.",
        "SUPABASE-TABLE-SERVICE-ROLE-INFO": "Keep service-role server-side; authenticate first.",
        "SUPABASE-POLICY-SERVICE-ROLE-INFO": "Keep service-role server-side; retain row checks.",
        "SUPABASE-SERVICE-ROLE-CLIENT": "Move service-role credentials server-side; authenticate.",
        "UPLOAD-CONTROLS-OBSERVED": "Keep file type and size checks in place before storage.",
        "UNPINNED-DEPENDENCY": "Pin the dependency version in the project lockfile.",
        "FIREBASE-API-KEY-INFO": "Restrict the client key to required APIs and app identity.",
        "HARDCODED-SECRET-SHAPE": "If live, revoke the value and remove it from source history.",
        "CLIENT-COMPONENT-SECRET": "Move privileged values server-side; expose authorized APIs.",
        "DART-SENSITIVE-LOGGING": "Redact sensitive values before writing diagnostic logs.",
        "DART-INSECURE-TOKEN-STORAGE": "Store session tokens in the platform secure storage API.",
        "DART-CERTIFICATE-CHECK-DISABLED": "Restore certificate validation and its trust settings.",
        "ANDROID-ALLOW-BACKUP": "Exclude sensitive app state from release backup rules.",
        "ANDROID-CLEARTEXT-TRAFFIC": "Disable release cleartext; allow exceptions only in debug.",
        "ANDROID-DEBUGGABLE": "Set android:debuggable to false in release configuration.",
        "ANDROID-EXPORTED-NO-PERMISSION": "Restrict exports unless public launch is required.",
        "ANDROID-BROAD-INTENT-FILTER": "Set an owned host; verify it with Digital Asset Links.",
    }
    if rule_id in supplemental:
        return supplemental[rule_id]
    if rule_id.startswith("OFFLINE-ADVISORY-"):
        return (
            "Upgrade the affected package to its fixed release and regenerate the dependency "
            "lockfile."
        )
    return _builtin_rule_remediations().get(
        rule_id,
        f"Inspect the matched {rule_id or 'unknown rule'} condition and preserve existing "
        "access controls while correcting it.",
    )


def _rule_specific_verification(rule_id: str, supplied: str) -> str:
    if supplied.strip():
        return supplied
    mapped = _RULE_VERIFY_QUESTIONS.get(rule_id)
    if mapped:
        return mapped
    if rule_id.startswith("OFFLINE-ADVISORY-"):
        return (
            "Regenerate the lockfile and rerun offline dependency analysis to confirm the fixed "
            "release."
        )
    return (
        f"Verify the {rule_id or 'unclassified'} match against the affected source and test "
        "its control."
    )


def _is_public_client_key(rule_id: str, *texts: str) -> bool:
    if rule_id == "FIREBASE-API-KEY-INFO":
        return True
    if rule_id not in {"NEXT-PUBLIC-SECRET", "CLIENT-COMPONENT-SECRET", "HARDCODED-CREDENTIAL"}:
        return False
    combined = " ".join(text for text in texts if text).casefold()
    return any(hint in combined for hint in _PUBLIC_KEY_HINTS)


def _extract_path(finding: Mapping[str, Any]) -> str:
    location = finding.get("location")
    if isinstance(location, str) and location.strip():
        return location.strip()
    for key in ("entry_point", "source_location", "sink_location"):
        loc = finding.get(key)
        if isinstance(loc, Mapping):
            file_val = loc.get("file")
            if isinstance(file_val, str) and file_val.strip():
                return file_val.strip()
    return ""


def _patch_safety(
    bucket: TriageBucket,
    rule_id: str,
    remediation: str,
    remediation_before: str,
    remediation_after: str,
) -> dict[str, Any]:
    combined_remediation = "\n".join(
        text for text in (remediation, remediation_before, remediation_after) if text
    )
    if _REMEDIATION_PLACEHOLDER_RE.search(combined_remediation):
        return {
            "safe_to_apply_blindly": False,
            "reason": (
                "Remediation contains placeholder hosts or values; replace with verified "
                "application-specific values before applying."
            ),
        }
    if remediation_before or remediation_after:
        return {
            "safe_to_apply_blindly": False,
            "reason": (
                "Remediation shows a generic before/after example; verify surrounding control "
                "flow, error contracts, and intent before editing."
            ),
        }
    if bucket == "verify_before_changing":
        return {
            "safe_to_apply_blindly": False,
            "reason": (
                "Correct fix depends on application intent, framework configuration, or "
                "external controls."
            ),
        }
    if rule_id == "VERBOSE-ERROR-EXPOSURE":
        return {
            "safe_to_apply_blindly": False,
            "reason": (
                "Must preserve the existing HTTP status code while moving internal error details "
                "to server-side logging."
            ),
        }
    if combined_remediation:
        return {
            "safe_to_apply_blindly": False,
            "reason": (
                "Static-analysis remediation guidance is context-dependent; confirm callers "
                "and tests before applying."
            ),
        }
    return {
        "safe_to_apply_blindly": False,
        "reason": "Automated findings require human verification before applying code changes.",
    }


def _unresolved_explanation_notes(finding: Mapping[str, Any]) -> list[str]:
    notes: list[str] = []
    controls = finding.get("controls_considered") or []
    conditions = finding.get("exploitability_conditions") or []
    why_not = finding.get("why_not_higher")
    what_raise = finding.get("what_would_raise_it")
    explanation = finding.get("explanation")
    if isinstance(explanation, Mapping):
        if not controls and explanation.get("controls_considered"):
            controls = explanation.get("controls_considered") or []
        if not conditions and explanation.get("exploitability_conditions"):
            conditions = explanation.get("exploitability_conditions") or []
        if not why_not and explanation.get("why_not_higher"):
            why_not = explanation.get("why_not_higher")
        if not what_raise and explanation.get("what_would_raise_it"):
            what_raise = explanation.get("what_would_raise_it")
    for item in (*controls, *conditions):
        text = str(item).strip()
        if text and any(
            marker in text.casefold()
            for marker in (
                "not verified",
                "unverified",
                "unknown",
                "missing",
                "unresolved",
                "not inspected",
                "depends on",
                "not observed",
            )
        ):
            notes.append(text)
    if isinstance(why_not, str) and why_not.strip():
        notes.append(why_not.strip())
    if isinstance(what_raise, str) and what_raise.strip():
        notes.append(what_raise.strip())
    return notes


def triage_finding(finding: Mapping[str, Any]) -> dict[str, Any]:
    """Compute a deterministic, non-persisted triage projection for one finding."""
    rule_id = str(finding.get("rule_id") or "").strip()
    severity = str(finding.get("severity") or "info").casefold()
    confidence = str(finding.get("confidence") or "possible").casefold()
    verdict = str(finding.get("verdict") or "needs_manual_review").casefold()
    tags = [str(tag).casefold() for tag in (finding.get("tags") or [])]
    path = _extract_path(finding)
    is_debug_path = bool(re.search(r"(?:^|[/\\])debug(?:[/\\]|$)", path, re.IGNORECASE))
    title = str(finding.get("title") or "")
    description = str(finding.get("description") or "")
    code_excerpt = str(finding.get("code_excerpt") or "")
    remediation = str(finding.get("remediation") or "")
    remediation_before = str(finding.get("remediation_before") or "")
    remediation_after = str(finding.get("remediation_after") or "")
    verification_step = str(finding.get("verification_step") or "").strip()

    original_severity = severity
    original_confidence = confidence
    original_verdict = verdict
    reasons: list[str] = []
    non_prod_segment = _classify_non_prod_path(path)
    is_placeholder = _has_placeholder_evidence(code_excerpt, title, description)
    is_public_key = _is_public_client_key(rule_id, title, description, code_excerpt)
    is_real_secret = rule_id in _SECRET_RULES and not is_placeholder and not is_public_key
    unresolved_notes = _unresolved_explanation_notes(finding)

    # Triage is a view projection. Keep the persisted finding untouched while
    # preventing weak evidence from being presented as a high-severity verdict.
    if confidence == "possible" and verdict in {"likely", "confirmed"}:
        logger.warning(
            "Downgrading %s verdict for possible-confidence finding %s", verdict, rule_id
        )
        verdict = "lead"
        reasons.append("Possible evidence cannot support a likely or confirmed verdict.")
    if severity in {"high", "critical"} and (
        (non_prod_segment and not is_real_secret) or confidence not in {"likely", "confirmed"}
    ):
        severity = "info" if non_prod_segment and not is_real_secret else "medium"
        logger.warning(
            "Downgrading %s assessment severity for finding %s", original_severity, rule_id
        )
        reasons.append(
            "Assessment severity was reduced because production reach or confidence is unconfirmed."
        )
    if is_real_secret and severity in {"info", "low"}:
        logger.warning(
            "Raising %s assessment severity for non-placeholder secret rule %s", severity, rule_id
        )
        severity = "medium"
    if non_prod_segment and not is_real_secret:
        severity = "info"
    if is_real_secret:
        reasons.append("A non-placeholder secret match remains actionable regardless of its path.")

    bucket: TriageBucket
    if is_real_secret:
        bucket = "worth_fixing"
        reasons.append("A committed non-public secret can be exposed from any project path.")
    elif non_prod_segment or "non-production-copy" in tags:
        bucket = "probably_low_risk"
        label = non_prod_segment or "non-production-copy"
        reasons.append(f"Path or tag indicates non-production code ({label}).")
    elif rule_id in _INFORMATIONAL_ONLY_RULES or (
        severity in {"info", "low"} and confidence == "low"
    ):
        bucket = "probably_low_risk"
        reasons.append(
            f"Informational or low-severity finding ({severity}) with {confidence} confidence."
        )
    elif is_placeholder:
        bucket = "probably_low_risk"
        reasons.append("Matched value or evidence appears to be a placeholder or local test value.")
    elif is_public_key:
        bucket = "verify_before_changing"
        reasons.append(
            "Client-side public/anon key is meant to be public; restrict permissions rather than "
            "blindly deleting it."
        )
    elif rule_id == "VERBOSE-ERROR-EXPOSURE":
        bucket = "worth_fixing"
        reasons.append(
            "Returning internal error details to clients leaks implementation context and should "
            "be replaced with a generic client message."
        )
    elif rule_id in _API_AND_SUPABASE_WORTH_FIXING_QUESTIONS:
        bucket = "worth_fixing"
        reasons.append(
            "Production API route or Supabase control finding affecting auth, validation, rate "
            "limiting, or RLS."
        )
    elif rule_id in _SECRET_RULES:
        bucket = "worth_fixing"
        reasons.append("Potential secret outside test or placeholder context.")
    elif rule_id == "ANDROID-DEBUGGABLE":
        bucket = "probably_low_risk" if is_debug_path else "worth_fixing"
        reasons.append(
            "Debuggable is confined to a debug path."
            if is_debug_path
            else "A debuggable Android build setting appears outside a debug path."
        )
    elif rule_id in _INTENT_DEPENDENT_RULES:
        bucket = "verify_before_changing"
        reasons.append(
            "Correct remediation depends on application intent or deployment configuration."
        )
    elif (
        (rule_id in _HIGH_RISK_PRODUCTION_RULES or rule_id.startswith("OFFLINE-ADVISORY-"))
        and severity in {"critical", "high", "medium"}
        and (confidence == "high" or verdict == "confirmed")
    ):
        bucket = "worth_fixing"
        reasons.append(
            f"Confirmed or high-confidence {severity}-severity finding in a production path."
        )
    elif confidence in {"possible", "lead", "manual_review"} or verdict in {
        "lead",
        "needs_manual_review",
        "weak_lead",
    }:
        bucket = "verify_before_changing"
        reasons.append(
            f"Confidence is {confidence} (verdict: {verdict}); confirm reachability and controls."
        )
    elif unresolved_notes:
        bucket = "verify_before_changing"
        reasons.append("Explanation lists unresolved controls or deployment conditions.")
    elif severity in {"critical", "high", "medium"}:
        bucket = "worth_fixing"
        reasons.append(f"{severity.capitalize()}-severity finding in a production path.")
    else:
        bucket = "probably_low_risk"
        reasons.append(f"Low-impact ({severity}) finding with no high-risk indicators.")

    if unresolved_notes and bucket == "verify_before_changing":
        reasons.append(f"Unresolved condition: {unresolved_notes[0]}")

    verify_first = _rule_specific_verification(rule_id, verification_step)

    if non_prod_segment and not is_real_secret:
        bucket = "probably_low_risk"
    if (
        bucket == "worth_fixing"
        and (severity not in {"medium", "high", "critical"} or non_prod_segment)
        and not is_real_secret
    ):
        bucket = "verify_before_changing" if severity != "info" else "probably_low_risk"
        reasons.append("Worth fixing requires at least medium severity in a production path.")

    rule_remediation = _rule_specific_remediation(rule_id, remediation)
    safe_remediation = _assessment_text(rule_remediation, rule_remediation)
    if _REMEDIATION_PLACEHOLDER_RE.search(
        "\n".join((remediation, remediation_before, remediation_after))
    ):
        safe_remediation = _assessment_text(
            _rule_specific_remediation(rule_id, ""),
            f"Correct the matched {rule_id or 'configuration'} condition while preserving "
            "its controls.",
        )
    if (
        is_placeholder
        and rule_id in {"ANDROID-EXPORTED-NO-PERMISSION"}
        and "launcher" in (title + description + code_excerpt).casefold()
    ):
        safe_remediation = (
            "Keep the launcher component exported so users and the system can start the app."
        )
    if rule_id == "ANDROID-EXPORTED-NO-PERMISSION":
        launcher = "launcher" in (title + description + code_excerpt).casefold()
        safe_remediation = (
            "Launcher activities must stay exported."
            if launcher
            else "Add a permission only if arbitrary apps must not launch this component."
        )
    elif rule_id == "ANDROID-BROAD-INTENT-FILTER":
        safe_remediation = (
            "Set android:host to a domain you own and verify the app link with Digital Asset Links."
        )

    headline = _assessment_text(
        title, rule_id.replace("-", " ").title() or "Code assessment finding"
    )
    why = _assessment_text(
        description,
        reasons[0] if reasons else "Review the evidence in its application context.",
    )
    fix_steps = [safe_remediation]
    verify_steps = [_assessment_text(verify_first, verify_first)]
    if verification_step and verification_step != verify_first:
        verify_steps.append(
            _assessment_text(verification_step, "Verify the observed behavior with a test.")
        )
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(severity, 4)
    effort = "S" if rule_id in _INFORMATIONAL_ONLY_RULES or severity in {"info", "low"} else "M"

    return {
        "severity": severity,
        "confidence": confidence,
        "verdict": verdict,
        "bucket": bucket,
        "priority_rank": rank,
        "headline": headline,
        "why_it_matters": why,
        "fix_steps": fix_steps,
        "verify_steps": verify_steps,
        "effort": effort,
        "reasons": reasons,
        "verify_first": verify_first,
        "patch_safety": _patch_safety(
            bucket, rule_id, remediation, remediation_before, remediation_after
        ),
        "original": {
            "severity": original_severity,
            "confidence": original_confidence,
            "verdict": original_verdict,
        },
    }


def extract_group_key(finding: Mapping[str, Any]) -> dict[str, str]:
    """Return file path and optional Supabase edge-function grouping metadata."""
    path = _extract_path(finding)
    normalized = path.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    edge_function = ""
    for index, part in enumerate(parts):
        if part.casefold() == "functions" and index + 1 < len(parts):
            candidate = parts[index + 1]
            if not candidate.startswith("_"):
                edge_function = candidate
            break
    return {
        "file": normalized or "unknown",
        "edge_function": edge_function,
    }


def infer_framework_hints(
    project_types: Sequence[str],
    coverage: Mapping[str, Any] | None,
    findings: Sequence[Mapping[str, Any]],
) -> tuple[list[str], bool]:
    """Return (framework_hints, inferred) from stored coverage or fallback inference."""
    stored = coverage.get("framework_hints") if isinstance(coverage, Mapping) else None
    if isinstance(stored, Sequence) and not isinstance(stored, (str, bytes)):
        cleaned = sorted({str(item).strip().casefold() for item in stored if str(item).strip()})
        if cleaned:
            return cleaned, False

    inferred: set[str] = {
        str(kind).strip().casefold() for kind in project_types if str(kind).strip()
    }
    for finding in findings:
        rule_id = str(finding.get("rule_id") or "").strip().upper()
        path = _extract_path(finding).replace("\\", "/").casefold()
        tags = {str(tag).strip().casefold() for tag in (finding.get("tags") or [])}
        excerpt = str(finding.get("code_excerpt") or "").casefold()

        if path.endswith(".dart") or "pubspec.yaml" in path or rule_id.startswith("DART-"):
            inferred.add("flutter")
        if (
            "androidmanifest.xml" in path
            or "network_security_config.xml" in path
            or "/android/" in path
            or path.startswith("android/")
            or rule_id.startswith("ANDROID-")
        ):
            inferred.add("android")
        if (
            "supabase/" in path
            or "/migrations/" in path
            or path.startswith("migrations/")
            or rule_id.startswith(("SUPABASE-", "DENO-"))
        ):
            inferred.add("supabase")
        if "next.config." in path or rule_id == "NEXT-PUBLIC-SECRET" or "nextjs" in tags:
            inferred.add("nextjs")
        if "fastapi" in tags or "fastapi" in excerpt or "fastapi" in path:
            inferred.add("fastapi")

    return sorted(inferred), True


def not_covered_checklist(
    framework_hints: Sequence[str],
    *,
    inferred: bool = False,
) -> list[dict[str, Any]]:
    """Build the 'Not covered by this scan' checklist with copyable commands."""
    hints = {str(hint).strip().casefold() for hint in framework_hints if str(hint).strip()}
    items: list[dict[str, Any]] = [
        {
            "id": "git-tracked-ignored",
            "title": "Check for tracked files that are also in .gitignore",
            "framework": "git",
            "commands": ["git ls-files -ci --exclude-standard"],
            "note": (
                "Files committed before .gitignore was updated remain in the repository and "
                "must be explicitly untracked."
            ),
            "inferred": False,
        },
        {
            "id": "git-history-secrets",
            "title": "Scan full git history for leaked secrets",
            "framework": "git",
            "commands": ["gitleaks git ."],
            "note": (
                "If a secret is found in history it must be rotated; deleting the file is not "
                "enough."
            ),
            "inferred": False,
        },
    ]

    if "flutter" in hints:
        items.append(
            {
                "id": "flutter-deps",
                "title": "Check outdated and vulnerable Flutter/Dart packages",
                "framework": "flutter",
                "commands": ["flutter pub outdated"],
                "note": "Lockfile dependencies and transitive Dart packages are not audited.",
                "inferred": inferred,
            }
        )
    if "node" in hints or "nextjs" in hints:
        items.append(
            {
                "id": "node-audit",
                "title": "Audit Node.js / Next.js dependencies",
                "framework": "nextjs" if "nextjs" in hints else "node",
                "commands": ["npm audit"],
                "note": "Installed npm packages and lockfile advisories were not verified live.",
                "inferred": inferred,
            }
        )
    if "python" in hints or "fastapi" in hints:
        items.append(
            {
                "id": "python-audit",
                "title": "Audit Python / FastAPI dependencies",
                "framework": "fastapi" if "fastapi" in hints else "python",
                "commands": ["pip-audit"],
                "note": "Python environment packages and lockfile advisories were not verified.",
                "inferred": inferred,
            }
        )
    if "supabase" in hints:
        items.append(
            {
                "id": "supabase-rls",
                "title": "Verify live Supabase RLS tables and policies in SQL editor",
                "framework": "supabase",
                "commands": [
                    "select tablename, rowsecurity from pg_tables where schemaname = 'public';",
                    (
                        "select tablename, policyname, roles, cmd, qual, with_check "
                        "from pg_policies where schemaname = 'public';"
                    ),
                ],
                "note": (
                    "Rows with rowsecurity = false or a policy whose qual/with_check is just "
                    '"true" need review.'
                ),
                "inferred": inferred,
            }
        )
    return items


def summarize_triage_buckets(
    findings: Sequence[Mapping[str, Any]],
    not_covered_count: int,
) -> dict[str, int]:
    """Return counts for the four-bucket scan summary."""
    counts = {
        "worth_fixing": 0,
        "verify_before_changing": 0,
        "probably_low_risk": 0,
        "not_covered": not_covered_count,
    }
    for finding in findings:
        bucket = str(triage_finding(finding)["bucket"])
        if bucket in counts:
            counts[bucket] += 1
    return counts
