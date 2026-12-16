"""Local record aggregation for the isolated Rust scoring and alert-rule workers."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.engine import Connection

from chinescan.core.capabilities import module_capabilities
from chinescan.core.dashboard_alerts import DashboardAlerts
from chinescan.core.storage.sqlite import SQLiteRepository
from chinescan.core.triage import triage_finding
from chinescan.malware_analysis.process import WorkerFailure, run_native_parser_worker

CONFIDENCE = {"confirmed": 1.0, "likely": 0.8, "possible": 0.55, "informational": 0.25}
SEVERITY_WEIGHT = {"critical": 40.0, "high": 25.0, "medium": 14.0, "low": 6.0, "info": 2.0}
SCORE_FORMULA = (
    "weights: critical=40, high=25, medium=14, low=6, info=2; "
    "clamp(round(100 - sum(severity_weight × confidence × 2^(-age_days/60)) "
    "- 50 × (1 - checks_completed/checks_total)), 0, 100); "
    "not scored until at least one check completes; Code Assessment factors: "
    "worth-fixing=1.0, verify-before-changing=0.5, low-risk/suppressed=0.0"
)


def _module_for_scanner(scanner: str) -> str:
    normalized = scanner.casefold()
    if normalized == "nmap" or normalized.startswith("nmap:"):
        return "Network Scanner"
    if normalized == "nuclei" or normalized.startswith("nuclei:"):
        return "Website Auditor"
    if "website-auditor" in normalized:
        return "Website Auditor"
    if "ssl-analyzer" in normalized:
        return "SSL Analyzer"
    if "malware" in normalized:
        return "Malware Triage"
    if "log" in normalized:
        return "Log Analysis"
    if "chain" in normalized or "trace" in normalized:
        return "On-chain Tracing"
    return "Code Assessment"


def _not_assessed_count(module: dict[str, object]) -> int:
    items = module.get("not_assessed")
    return len(items) if isinstance(items, list) else 0


class DashboardIntelligence:
    def __init__(self, repository: SQLiteRepository, alerts: DashboardAlerts) -> None:
        self.repository = repository
        self.alerts = alerts

    def score_modules(self) -> list[dict[str, Any]]:
        capabilities = module_capabilities()
        completed: dict[str, int] = {}
        not_assessed: dict[str, int] = {}
        not_assessed_labels: dict[str, set[str]] = {}
        findings: dict[str, list[dict[str, Any]]] = {
            str(module["name"]): [] for module in capabilities
        }
        finding_ledger_inputs: dict[str, list[dict[str, Any]]] = {
            str(module["name"]): [] for module in capabilities
        }
        records_by_type = self.repository.list_record_types(
            ["scan", "finding", "malware_analysis", "website_audit_result"]
        )
        website_audit_scan_ids = {
            str(item.get("scan_id"))
            for item in records_by_type["website_audit_result"]
            if item.get("scan_id")
        }
        for scan in records_by_type["scan"]:
            scanner = str(scan.get("scanner", ""))
            module = _module_for_scanner(scanner)
            if (
                module == "Website Auditor"
                and "website-auditor" in scanner.casefold()
                and str(scan.get("scan_id")) in website_audit_scan_ids
            ):
                continue
            if str(scan.get("status", "")).casefold() in {
                "complete",
                "completed",
                "succeeded",
                "partial",
            }:
                assessment = scan.get("code_assessment") or {}
                coverage = scan.get("coverage") or {}
                checks = max(1, int(assessment.get("files_scanned", 0) or 0))
                gaps = sum(
                    max(1, int(gap.get("count", 1) or 1))
                    for gap in coverage.get("gaps", [])
                    if isinstance(gap, dict)
                )
                excluded = max(0, int(assessment.get("files_excluded", 0) or 0))
                not_assessed[module] = (
                    not_assessed.get(module, 0)
                    + gaps
                    + excluded
                    + len(coverage.get("not_assessed", []))
                )
                completed[module] = completed.get(module, 0) + checks
                labels = not_assessed_labels.setdefault(module, set())
                for item in coverage.get("not_assessed", []):
                    if isinstance(item, str) and item.strip():
                        labels.add(item.strip())
                for gap in coverage.get("gaps", []):
                    if isinstance(gap, dict):
                        reason = str(
                            gap.get("reason") or gap.get("code") or "Unspecified coverage gap"
                        )
                        count = max(1, int(gap.get("count", 1) or 1))
                        labels.add(f"{reason} ({count})")
                if excluded:
                    labels.add(f"Files excluded by scan policy ({excluded})")
        for audit in records_by_type["website_audit_result"]:
            checks = audit.get("checks", {})
            if not isinstance(checks, dict):
                continue
            for name, raw_check in checks.items():
                if not isinstance(raw_check, dict):
                    continue
                status = str(raw_check.get("status", "not assessed")).casefold()
                if status in {"not assessed", "skipped-with-reason"}:
                    not_assessed["Website Auditor"] = not_assessed.get("Website Auditor", 0) + 1
                    not_assessed_labels.setdefault("Website Auditor", set()).add(
                        f"{name}: {raw_check.get('reason') or 'not assessed'}"
                    )
                elif status in {"passed", "passed with notes", "failed"}:
                    completed["Website Auditor"] = completed.get("Website Auditor", 0) + 1
        for finding in records_by_type["finding"]:
            module_name = _module_for_scanner(str(finding.get("scanner", "")))
            occurred = (
                finding.get("created_at")
                or finding.get("detected_at")
                or finding.get("occurred_at")
            )
            try:
                created = (
                    datetime.fromisoformat(str(occurred).replace("Z", "+00:00"))
                    if occurred
                    else datetime.now(UTC)
                )
                if created.tzinfo is None:
                    created = created.replace(tzinfo=UTC)
                age = max(
                    0.0, (datetime.now(UTC) - created.astimezone(UTC)).total_seconds() / 86400
                )
            except ValueError:
                age = 0.0
            confidence = str(finding.get("confidence", "possible")).casefold()
            if module_name not in findings:
                findings[module_name] = []
                finding_ledger_inputs[module_name] = []
            raw_severity = str(finding.get("severity", "info")).casefold()
            raw_confidence = CONFIDENCE.get(confidence, 0.55)
            is_code_assessment = module_name == "Code Assessment"
            assessment = triage_finding(finding) if is_code_assessment else None
            bucket = str(assessment["bucket"]) if assessment else ""
            assessment_severity = (
                str(assessment["severity"]).casefold() if assessment else raw_severity
            )
            score_factor = (
                1.0
                if not assessment or bucket == "worth_fixing"
                else 0.5
                if bucket == "verify_before_changing"
                else 0.0
            )
            excluded_reason = (
                (
                    "Low-risk and suppressed Code Assessment findings use factor 0.0 and do not "
                    "reduce the score."
                )
                if is_code_assessment and score_factor == 0.0
                else "Informational findings are excluded from scoring."
                if assessment_severity == "info"
                else ""
            )
            metadata = {
                "finding_id": str(finding.get("finding_id") or ""),
                "severity": raw_severity,
                "assessment_severity": assessment_severity,
                "confidence": raw_confidence,
                "age_days": age,
                "score_factor": score_factor,
                "effective_confidence": raw_confidence * score_factor,
                "assessment_bucket": bucket or None,
                "excluded_reason": excluded_reason,
            }
            finding_ledger_inputs[module_name].append(metadata)
            if not excluded_reason:
                findings[module_name].append(
                    {
                        "severity": assessment_severity,
                        "confidence": metadata["effective_confidence"],
                        "age_days": age,
                    }
                )
        for analysis in records_by_type["malware_analysis"]:
            status = str(analysis.get("status", "")).casefold()
            if status not in {"complete", "completed", "partial", "succeeded"}:
                continue
            module_name = "Malware Triage"
            completed[module_name] = completed.get(module_name, 0) + 1
            result = analysis.get("result")
            if isinstance(result, dict):
                warnings = result.get("warnings", [])
                if isinstance(warnings, list):
                    not_assessed[module_name] = not_assessed.get(module_name, 0) + len(warnings)
                verdict = str(result.get("verdict", "")).casefold()
                severity = {
                    "likely-malicious": "critical",
                    "suspicious": "high",
                }.get(verdict)
                if severity:
                    findings.setdefault(module_name, []).append(
                        {
                            "severity": severity,
                            "confidence": 0.8 if severity == "critical" else 0.65,
                            "age_days": 0.0,
                        }
                    )
                    finding_ledger_inputs.setdefault(module_name, []).append(
                        {
                            "finding_id": str(analysis.get("analysis_id") or ""),
                            "severity": severity,
                            "confidence": 0.8 if severity == "critical" else 0.65,
                            "age_days": 0.0,
                            "score_factor": 1.0,
                            "effective_confidence": 0.8 if severity == "critical" else 0.65,
                            "assessment_bucket": None,
                            "excluded_reason": "",
                        }
                    )
        inputs: list[dict[str, Any]] = []
        for module_row in capabilities:
            name = str(module_row["name"])
            done = completed.get(name, 0)
            missing = module_row.get("not_assessed", [])
            unassessed_default = len(missing) if isinstance(missing, list) else 0
            unassessed = not_assessed.get(name, unassessed_default)
            check_labels = not_assessed_labels.get(name)
            if not check_labels and done == 0 and isinstance(missing, list):
                check_labels = {str(item) for item in missing}
            inputs.append(
                {
                    "module": name,
                    "checks_completed": done,
                    "checks_total": done + unassessed,
                    "findings": findings.get(name, []),
                    "not_assessed_checks": sorted(check_labels or set()),
                }
            )
        try:
            encoded = json.dumps(inputs, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            response = run_native_parser_worker("score", encoded)
            results = response.get("result")
            if not isinstance(results, list) or len(results) != len(inputs):
                raise WorkerFailure("Scoring worker returned an invalid result.")
            return [
                self._add_score_ledger(
                    dict(result),
                    finding_ledger_inputs.get(str(result.get("module", "")), []),
                    next(
                        (item for item in inputs if item["module"] == result.get("module")),
                        {},
                    ),
                )
                for result in results
                if isinstance(result, dict)
            ]
        except (WorkerFailure, ValueError, TypeError):
            # This formula operates only on the persisted inputs assembled above;
            # keep dashboard scoring useful if the isolated Rust worker is absent.
            return [
                self._add_score_ledger(
                    self._fallback_score(item),
                    finding_ledger_inputs.get(str(item.get("module", "")), []),
                    item,
                )
                for item in inputs
            ]

    @staticmethod
    def _add_score_ledger(
        result: dict[str, Any],
        all_findings: list[dict[str, Any]],
        score_input: dict[str, Any],
    ) -> dict[str, Any]:
        """Add a reconciled explanation around the unchanged Rust formula."""
        breakdown = result.get("findings")
        score_findings = (
            [item for item in breakdown if isinstance(item, dict)]
            if isinstance(breakdown, list)
            else []
        )
        scored_meta = [item for item in all_findings if not item.get("excluded_reason")]
        ledger_findings: list[dict[str, Any]] = []
        lines: list[dict[str, Any]] = [{"kind": "base", "label": "Starting score", "points": 100.0}]
        raw_penalty = 0.0
        for meta, scored in zip(scored_meta, score_findings, strict=False):
            entry = dict(scored)
            entry.update(
                {
                    "finding_id": meta.get("finding_id"),
                    "original_severity": meta.get("severity"),
                    "original_confidence": meta.get("confidence"),
                    "score_factor": meta.get("score_factor"),
                    "assessment_bucket": meta.get("assessment_bucket"),
                    "excluded_reason": None,
                }
            )
            penalty = float(scored.get("penalty", 0.0))
            raw_penalty += penalty
            ledger_findings.append(entry)
            rule_label = f"Finding {meta.get('finding_id') or '(id unavailable)'}"
            factor = float(meta.get("score_factor", 1.0))
            original_confidence = float(meta.get("confidence", 0.0))
            effective_confidence = float(meta.get("effective_confidence", 0.0))
            weight = float(scored.get("severity_weight", 0.0))
            decay = float(scored.get("decay_factor", 1.0))
            lines.append(
                {
                    "kind": "finding",
                    "label": rule_label,
                    "points": -penalty,
                    "detail": (
                        f"{scored.get('severity')} weight {weight:g} × effective confidence "
                        f"{effective_confidence:.4f} ({original_confidence:.4f} × {factor:.2f}) "
                        f"× age decay {decay:.4f}"
                        + (
                            f"; assessment severity from stored {meta.get('severity')}"
                            if meta.get("severity") != scored.get("severity")
                            else ""
                        )
                    ),
                }
            )
        for meta in all_findings:
            if not meta.get("excluded_reason"):
                continue
            entry = {
                "severity": meta.get("severity", "info"),
                "assessment_severity": meta.get(
                    "assessment_severity", meta.get("severity", "info")
                ),
                "severity_weight": 0.0,
                "confidence": meta.get("effective_confidence", 0.0),
                "original_confidence": meta.get("confidence", 0.0),
                "age_days": meta.get("age_days", 0.0),
                "decay_factor": 2.0 ** (-float(meta.get("age_days", 0.0)) / 60.0),
                "penalty": 0.0,
                "explanation": str(meta["excluded_reason"]),
                "finding_id": meta.get("finding_id"),
                "score_factor": 0.0,
                "assessment_bucket": meta.get("assessment_bucket"),
                "excluded_reason": meta["excluded_reason"],
            }
            ledger_findings.append(entry)
            lines.append(
                {
                    "kind": "finding",
                    "label": f"Finding {meta.get('finding_id') or '(id unavailable)'}",
                    "points": 0.0,
                    "detail": str(meta["excluded_reason"]),
                }
            )
        result["findings"] = ledger_findings
        capped_penalty = float(result.get("finding_penalty", 0.0))
        cap_credit = max(0.0, raw_penalty - capped_penalty)
        lines.append(
            {
                "kind": "finding_cap",
                "label": "100-point finding-penalty cap",
                "points": cap_credit,
                "detail": "Finding deductions are capped at 100 points.",
            }
        )
        coverage_penalty = float(result.get("coverage_penalty", 0.0))
        completed = int(result.get("checks_completed", 0) or 0)
        total = int(result.get("checks_total", 0) or 0)
        checks = score_input.get("not_assessed_checks", [])
        check_names = ", ".join(str(item) for item in checks) if isinstance(checks, list) else ""
        if not check_names:
            check_names = "no named checks were supplied"
        lines.append(
            {
                "kind": "coverage",
                "label": "Coverage penalty",
                "points": -coverage_penalty,
                "detail": (f"50 × (1 − {completed}/{total}); checks not completed: {check_names}"),
            }
        )
        score = result.get("score")
        if score is not None:
            pre_round = 100.0 - capped_penalty - coverage_penalty
            rounded = math.floor(pre_round + 0.5) if pre_round >= 0 else math.ceil(pre_round - 0.5)
            clamped = min(100, max(0, rounded))
            round_adjustment = rounded - pre_round
            clamp_adjustment = clamped - rounded
            lines.extend(
                [
                    {
                        "kind": "rounding",
                        "label": "Rounding to nearest integer",
                        "points": round_adjustment,
                        "detail": f"{pre_round:.6f} rounds to {rounded}.",
                    },
                    {
                        "kind": "clamping",
                        "label": "Clamping to 0–100",
                        "points": clamp_adjustment,
                        "detail": f"{rounded} is clamped to {clamped}.",
                    },
                ]
            )
            ledger_sum = sum(float(line["points"]) for line in lines)
            if abs(ledger_sum - float(score)) > 1e-7:
                raise ValueError("Scoring ledger does not reconcile with displayed score.")
            # Keep the displayed ledger total exactly equal to the integer score;
            # binary floating-point addition can otherwise leave a tiny residue.
            result["score_ledger_total"] = float(score)
        else:
            lines.append(
                {
                    "kind": "not_scored",
                    "label": "Final score",
                    "points": None,
                    "detail": "Not scored until at least one check completes.",
                }
            )
            result["score_ledger_total"] = None
        result["score_ledger"] = lines
        return result

    @staticmethod
    def _fallback_score(item: dict[str, Any]) -> dict[str, Any]:
        completed = int(item.get("checks_completed", 0) or 0)
        total = max(completed, int(item.get("checks_total", completed) or 0))
        not_assessed = total - completed
        coverage = completed / total if total else 0.0
        coverage_penalty = 50.0 * (1.0 - coverage)
        breakdown: list[dict[str, Any]] = []
        raw_findings = item.get("findings", [])
        for finding in raw_findings if isinstance(raw_findings, list) else []:
            if not isinstance(finding, dict):
                continue
            severity = str(finding.get("severity", "info")).casefold()
            confidence = min(1.0, max(0.0, float(finding.get("confidence", 0.55))))
            age = max(0.0, float(finding.get("age_days", 0.0)))
            decay = 2.0 ** (-age / 60.0)
            weight = SEVERITY_WEIGHT.get(severity, 0.0)
            breakdown.append(
                {
                    "severity": severity,
                    "severity_weight": weight,
                    "confidence": confidence,
                    "age_days": age,
                    "decay_factor": decay,
                    "penalty": weight * confidence * decay,
                    "explanation": (
                        f"{severity} severity × {confidence:.2f} confidence × "
                        f"{decay:.3f} 60-day half-life decay"
                    ),
                }
            )
        finding_penalty = min(100.0, sum(item["penalty"] for item in breakdown))
        raw_score = 100 - finding_penalty - coverage_penalty
        score = min(100, max(0, math.floor(raw_score + 0.5))) if completed > 0 else None
        explanation = (
            f"Scored {score}/100 from persisted assessment inputs."
            if score is not None
            else "Not scored: no checks have completed."
        )
        return {
            "module": item["module"],
            "score": score,
            "checks_completed": completed,
            "checks_total": total,
            "checks_not_assessed": not_assessed,
            "coverage_fraction": coverage,
            "coverage_penalty": coverage_penalty,
            "finding_penalty": finding_penalty,
            "findings": breakdown,
            "formula": SCORE_FORMULA,
            "inputs": {
                **item,
                "reason": (
                    "Native scoring worker unavailable; persisted inputs scored "
                    "with the same local formula."
                ),
            },
            "why_this_score": (
                f"{explanation} Based on {completed} checks, {not_assessed} not assessed."
            ),
        }

    def refresh_alerts(
        self,
        extra_signals: list[dict[str, str]] | None = None,
        *,
        connection: Connection | None = None,
        existing_fingerprints: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        repeated_signals = list(extra_signals or [])
        signals = list(repeated_signals)
        records_by_type = self.repository.list_record_types(
            ["finding", "scan", "malware_analysis", "authorization_guard_block"],
            connection=connection,
        )
        for finding in records_by_type["finding"]:
            if str(finding.get("severity", "")).casefold() == "critical":
                identifier = str(finding.get("finding_id", ""))[:255]
                if identifier:
                    signals.append(
                        {
                            "key": "critical:" + identifier,
                            "kind": "critical_finding",
                            "summary": "A critical finding was recorded for a local assessment.",
                            "module": _module_for_scanner(str(finding.get("scanner", ""))),
                        }
                    )
        for scan in records_by_type["scan"]:
            if str(scan.get("status", "")).casefold() in {"failed", "error", "scan_failed"}:
                identifier = str(scan.get("scan_id", ""))[:255]
                if identifier:
                    signals.append(
                        {
                            "key": "scan-failure:" + identifier,
                            "kind": "scan_failure",
                            "summary": "A local assessment did not complete successfully.",
                            "module": _module_for_scanner(str(scan.get("scanner", ""))),
                        }
                    )
        for analysis in records_by_type["malware_analysis"]:
            result = analysis.get("result") or {}
            if isinstance(result, dict) and (
                result.get("findings")
                or int(result.get("indicator_count", 0) or 0) > 0
                or str(result.get("verdict", "")).casefold() in {"likely-malicious", "malicious"}
            ):
                identifier = str(analysis.get("analysis_id", ""))[:255]
                if identifier:
                    signals.append(
                        {
                            "key": "malware-hit:" + identifier,
                            "kind": "malware_hit",
                            "summary": "Static malware triage produced one or more indicators.",
                            "module": "Malware Triage",
                        }
                    )
        for record in records_by_type["authorization_guard_block"]:
            identifier = str(record.get("event_id", record.get("record_id", "")))[:255]
            if identifier:
                signals.append(
                    {
                        "key": "authorization-block:" + identifier,
                        "kind": "authorization_block",
                        "summary": "A local authorization guard blocked an operation.",
                        "module": str(record.get("module", "Security Dashboard"))[:80],
                    }
                )
        return self._persist_signals(
            signals, repeated_signals, existing_fingerprints=existing_fingerprints
        )

    def record_security_signal(self, signal: dict[str, str]) -> list[dict[str, Any]]:
        """Persist one server-generated security alert without scanning tenant records."""
        if signal.get("kind") not in {"authorization_block", "repeated_auth_failure"}:
            raise ValueError("Unsupported dashboard security signal.")
        return self._persist_signals([signal], [signal])

    def _persist_signals(
        self,
        signals: list[dict[str, str]],
        repeated_signals: list[dict[str, str]],
        *,
        existing_fingerprints: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        if not signals:
            return []
        try:
            response = run_native_parser_worker(
                "alert-rules", json.dumps(signals, separators=(",", ":")).encode("utf-8")
            )
            results = response.get("result")
            if not isinstance(results, list):
                return []
        except (WorkerFailure, ValueError, TypeError):
            return []
        repeated_keys = {signal.get("key") for signal in repeated_signals}
        created = []
        for item in results:
            if not isinstance(item, dict) or not item.get("fingerprint"):
                continue
            fingerprint = str(item["fingerprint"])
            count_duplicate = any(
                fingerprint.endswith(":" + str(key)) for key in repeated_keys if key
            )
            if (
                existing_fingerprints is not None
                and fingerprint in existing_fingerprints
                and not count_duplicate
            ):
                continue
            created.append(self.alerts.create_once(item, count_duplicate=count_duplicate))
        return created

    @staticmethod
    def repeated_auth_signal(scope_key: str) -> dict[str, str]:
        digest = hashlib.sha256(scope_key.encode("utf-8", errors="replace")).hexdigest()[:32]
        return {
            "key": "auth-failures:" + digest,
            "kind": "repeated_auth_failure",
            "summary": "Repeated unsuccessful local sign-in attempts were observed.",
            "module": "Security Dashboard",
        }
