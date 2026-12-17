"""Deterministic, read-only Code Assessment report projection."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from chinescan.core.triage import HONEST_SCOPE_STATEMENT, extract_group_key, triage_finding

_FILLER = re.compile(r"\b(?:requires review|static first-pass evidence only)\b", re.I)


def build_supabase_controls_inventory(
    sources: Mapping[str, str], config_text: str | None = None
) -> list[dict[str, Any]]:
    """Summarize static control patterns without calling a control absent."""
    inventory: list[dict[str, Any]] = []
    for path, text in sorted(sources.items()):
        normalized = path.replace("\\", "/")
        match = re.search(r"(?:^|/)supabase/functions/([^/]+)/index\.ts$", normalized, re.I)
        if not match or match.group(1).startswith("_"):
            continue
        function = match.group(1)
        checks = {
            "Caller authentication": re.findall(
                r"headers\??\.get\s*\(\s*['\"]authorization['\"]|"
                r"auth\.getUser\s*\(|(?:verifyJWT|verifyJwt|verify_jwt|jwtVerify)\s*\(",
                text,
                re.I,
            ),
            "Ownership or access check": re.findall(
                r"\.eq\s*\(\s*['\"](?:id|user_id|owner_id)['\"]\s*,\s*(?:user|auth)\.id|"
                r"\b(?:owner|user|tenant)_?(?:id)?\s*(?:===|==|!==|!=)\s*\w+|"
                r"authorize\w*\s*\(|canAccess\w*\s*\(",
                text,
                re.I,
            ),
            "Request body size cap": re.findall(
                r"content-length|maxBodySize|max_body_size|byteLimit|byte_limit|\bmaxBytes\b",
                text,
                re.I,
            ),
            "Rate limiting": re.findall(r"rateLimit|rate_limit|throttle|limiter", text, re.I),
            "CORS": re.findall(r"Access-Control-Allow-Origin|corsHeaders|cors_headers", text, re.I),
            "Generic error response": re.findall(
                r"Internal server error|Request failed|Something went wrong|error:\s*['\"]",
                text,
                re.I,
            ),
        }
        controls = {
            name: (
                "observed by static patterns: " + ", ".join(sorted(set(matches))[:3])
                if matches
                else "not observed by static analysis; verify"
            )
            for name, matches in checks.items()
        }
        section = re.search(
            rf"(?ms)^\[functions\.{re.escape(function)}\]\s*(.*?)(?=^\[|\Z)",
            config_text or "",
        )
        verify_jwt = (
            re.search(r"(?m)^\s*verify_jwt\s*=\s*(true|false)\s*$", section.group(1))
            if section
            else None
        )
        controls["verify_jwt (supabase/config.toml)"] = (
            f"observed by static patterns: {verify_jwt.group(1).lower()}"
            if verify_jwt
            else "not observed by static analysis; verify"
        )
        inventory.append({"function": function, "path": normalized, "controls": controls})
    return inventory


def build_assessment_report(
    findings: Sequence[Mapping[str, Any]],
    not_covered: Sequence[Mapping[str, Any]] = (),
    controls_inventory: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Build grouped report sections without changing stored finding records."""
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in findings:
        assessment = triage_finding(finding)
        group = extract_group_key(finding)
        location = str(finding.get("location") or "unknown")
        lines = finding.get("line_numbers") or []
        parsed_path, separator, parsed_line = group["file"].rpartition(":")
        if separator and parsed_line.isdigit():
            group["file"] = parsed_path
            if not any(str(line).isdigit() for line in lines):
                lines = [int(parsed_line)]
        loc = {
            "file": group["file"],
            "line_numbers": sorted({int(line) for line in lines if str(line).isdigit()}),
        }
        if not loc["line_numbers"] and ":" in location:
            path, _, tail = location.rpartition(":")
            if tail.isdigit():
                loc = {"file": path, "line_numbers": [int(tail)]}
        rule = str(finding.get("rule_id") or "UNKNOWN")
        problem = {
            "rule_id": rule,
            "headline": assessment["headline"],
            "severity": assessment["severity"],
            "confidence": assessment["confidence"],
            "confidence_explanation": assessment["confidence_explanation"],
            "bucket": assessment["bucket"],
            "reason_codes": assessment["reason_codes"],
            "priority_rank": assessment["priority_rank"],
            "why_it_matters": assessment["why_it_matters"],
            "fix_steps": assessment["fix_steps"],
            "verify_steps": assessment["verify_steps"],
            "effort": assessment["effort"],
            "patch_safety": assessment["patch_safety"],
            "count": 1,
            "locations": [loc],
        }
        logical_file = group["edge_function"] or group["file"]
        key = ("edge-function", logical_file) if group["edge_function"] else ("rule", rule)
        item = groups.get(key)
        if item is None:
            item = {
                "rule_id": rule,
                "headline": assessment["headline"],
                "severity": assessment["severity"],
                "confidence": assessment["confidence"],
                "confidence_explanation": assessment["confidence_explanation"],
                "bucket": assessment["bucket"],
                "priority_rank": assessment["priority_rank"],
                "why_it_matters": assessment["why_it_matters"],
                "fix_steps": assessment["fix_steps"],
                "verify_steps": assessment["verify_steps"],
                "effort": assessment["effort"],
                "patch_safety": assessment["patch_safety"],
                "locations": [],
                "problems": [],
                "also_matched": set(),
                "edge_function": group["edge_function"],
            }
            groups[key] = item
        duplicate_problem = next(
            (
                current
                for current in item["problems"]
                if all(
                    current[field] == problem[field]
                    for field in (
                        "rule_id",
                        "headline",
                        "bucket",
                        "why_it_matters",
                        "fix_steps",
                        "verify_steps",
                        "effort",
                    )
                )
            ),
            None,
        )
        if duplicate_problem is None:
            item["problems"].append(problem)
        elif loc not in duplicate_problem["locations"]:
            duplicate_problem["count"] += 1
            duplicate_problem["locations"].append(loc)
        else:
            duplicate_problem["count"] += 1
        if item["rule_id"] != rule:
            item["also_matched"].add(rule)
        if item["rule_id"] != rule and assessment["priority_rank"] < item["priority_rank"]:
            item.update(
                {
                    "rule_id": rule,
                    "headline": assessment["headline"],
                    "severity": assessment["severity"],
                    "confidence": assessment["confidence"],
                    "confidence_explanation": assessment["confidence_explanation"],
                    "bucket": assessment["bucket"],
                    "priority_rank": assessment["priority_rank"],
                    "why_it_matters": assessment["why_it_matters"],
                    "fix_steps": assessment["fix_steps"],
                    "verify_steps": assessment["verify_steps"],
                    "effort": assessment["effort"],
                    "patch_safety": assessment["patch_safety"],
                }
            )
        if loc not in item["locations"]:
            item["locations"].append(loc)
        item["also_matched"].update(
            str(value)
            for value in (finding.get("contributing_rule_ids") or [])
            if str(value) != rule
        )

    # Merge rules only when they identify the same handler location. Keep the
    # highest-priority item as the primary and retain the other rule names.
    by_handler: dict[tuple[str, tuple[int, ...]], list[dict[str, Any]]] = defaultdict(list)
    for item in groups.values():
        for loc in item["locations"]:
            by_handler[(str(loc["file"]), tuple(loc["line_numbers"]))].append(item)
    suppressed: set[int] = set()
    for related in by_handler.values():
        distinct = list({id(item): item for item in related}.values())
        if len(distinct) > 1:
            primary = min(distinct, key=lambda item: (item["priority_rank"], item["rule_id"]))
            for item in distinct:
                if item is primary:
                    continue
                primary["also_matched"].add(item["rule_id"])
                primary["also_matched"].update(item["also_matched"])
                primary["problems"].extend(
                    problem
                    for problem in item["problems"]
                    if not any(
                        all(
                            current[field] == problem[field]
                            for field in (
                                "rule_id",
                                "headline",
                                "bucket",
                                "why_it_matters",
                                "fix_steps",
                                "verify_steps",
                                "effort",
                            )
                        )
                        for current in primary["problems"]
                    )
                )
                locations = [*primary["locations"], *item["locations"]]
                primary["locations"] = list(
                    {
                        (str(location["file"]), tuple(location["line_numbers"])): location
                        for location in locations
                    }.values()
                )
                suppressed.add(id(item))

    items = [
        {
            **item,
            "also_matched": sorted(item["also_matched"] - {item["rule_id"]}),
            "problems": sorted(
                item["problems"],
                key=lambda problem: (
                    problem["priority_rank"],
                    problem["rule_id"],
                    problem["headline"].casefold(),
                ),
            ),
            "locations": sorted(
                item["locations"], key=lambda loc: (loc["file"], loc["line_numbers"])
            ),
        }
        for item in groups.values()
        if id(item) not in suppressed
    ]
    items.sort(
        key=lambda item: (item["priority_rank"], item["headline"].casefold(), item["rule_id"])
    )
    partition_counts: Counter[str] = Counter()
    suppression_audit: Counter[tuple[str, str, str]] = Counter()
    for finding in findings:
        assessment = triage_finding(finding)
        bucket = str(assessment["bucket"])
        partition_counts[bucket] += 1
        if bucket == "worth_fixing":
            continue
        rule_id = str(finding.get("rule_id") or "UNKNOWN")
        reason_codes = assessment.get("reason_codes") or ["TRIAGE_REVIEW"]
        path_pattern = _audit_path_pattern(finding, reason_codes)
        for reason_code in reason_codes:
            suppression_audit[(str(reason_code), rule_id, path_pattern)] += 1
    low_risk: list[dict[str, Any]] = []
    low_risk_reasons: Counter[str] = Counter()
    for item in items:
        for problem in item["problems"]:
            if problem["bucket"] == "probably_low_risk":
                reason_codes = problem.get("reason_codes") or ["LOW_RISK_CONTEXT"]
                count = int(problem.get("count", 1) or 1)
                low_risk_reasons.update({str(code): count for code in reason_codes})
                low_risk.append(
                    {
                        "reason": problem["why_it_matters"],
                        "reason_codes": reason_codes,
                        "rule_id": problem["rule_id"],
                        "headline": problem["headline"],
                        "locations": problem["locations"],
                        "count": count,
                    }
                )
    actionable = _project_bucket_items(items, "worth_fixing")
    checks = _project_bucket_items(items, "verify_before_changing")
    return {
        "scope_statement": HONEST_SCOPE_STATEMENT,
        "fix_list": actionable,
        "check_before_changing": checks,
        "no_action_needed": low_risk,
        "low_risk_summary": {
            "items": sum(int(item.get("count", 1) or 1) for item in low_risk),
            "by_reason": dict(sorted(low_risk_reasons.items())),
        },
        "triage_partition": {
            "unfiltered_findings": len(findings),
            "by_bucket": dict(sorted(partition_counts.items())),
            "partition_total": sum(partition_counts.values()),
        },
        "suppression_audit": {
            "demoted_findings": partition_counts["verify_before_changing"]
            + partition_counts["probably_low_risk"],
            "by_reason_rule_path": [
                {
                    "reason_code": reason,
                    "rule_id": rule,
                    "path_pattern": path_pattern,
                    "count": count,
                }
                for (reason, rule, path_pattern), count in sorted(suppression_audit.items())
            ],
        },
        "not_covered": list(not_covered),
        "controls_inventory": list(controls_inventory),
    }


def _project_bucket_items(
    items: Sequence[Mapping[str, Any]], bucket: str
) -> list[dict[str, Any]]:
    """Return bucket-scoped report items so each problem appears in one section only."""
    projected: list[dict[str, Any]] = []
    for item in items:
        bucket_problems = [
            problem for problem in item["problems"] if problem["bucket"] == bucket
        ]
        if not bucket_problems:
            continue
        primary = min(
            bucket_problems,
            key=lambda problem: (
                problem["priority_rank"],
                problem["rule_id"],
                problem["headline"].casefold(),
            ),
        )
        bucket_locations = sorted(
            {
                (str(loc["file"]), tuple(loc["line_numbers"])): loc
                for problem in bucket_problems
                for loc in problem["locations"]
            }.values(),
            key=lambda loc: (loc["file"], loc["line_numbers"]),
        )
        bucket_rules = {str(problem["rule_id"]) for problem in bucket_problems}
        excluded_rules = {
            str(problem["rule_id"]) for problem in item["problems"]
        } - bucket_rules
        also_matched = sorted(
            (set(item.get("also_matched") or []) - excluded_rules - {primary["rule_id"]})
            | (bucket_rules - {primary["rule_id"]})
        )
        projected.append(
            {
                **item,
                "rule_id": primary["rule_id"],
                "headline": primary["headline"],
                "severity": primary["severity"],
                "confidence": primary["confidence"],
                "confidence_explanation": primary["confidence_explanation"],
                "bucket": bucket,
                "priority_rank": primary["priority_rank"],
                "why_it_matters": primary["why_it_matters"],
                "fix_steps": primary["fix_steps"],
                "verify_steps": primary["verify_steps"],
                "effort": primary["effort"],
                "patch_safety": primary["patch_safety"],
                "locations": bucket_locations,
                "problems": bucket_problems,
                "also_matched": also_matched,
            }
        )
    projected.sort(
        key=lambda item: (item["priority_rank"], item["headline"].casefold(), item["rule_id"])
    )
    return projected


def _audit_path_pattern(finding: Mapping[str, Any], reason_codes: Sequence[str]) -> str:
    for tag in finding.get("tags") or []:
        if isinstance(tag, str) and tag.startswith("path-class:"):
            return tag.partition(":")[2].casefold() or "other"
    for reason in reason_codes:
        if reason.startswith("NON_PRODUCTION_PATH_"):
            return reason.removeprefix("NON_PRODUCTION_PATH_").casefold()
        if reason.startswith("NON_PRODUCTION_SOURCE_"):
            return reason.removeprefix("NON_PRODUCTION_SOURCE_").casefold()
    path = str(finding.get("location") or "").replace("\\", "/").casefold()
    parts = path.split("/")
    known = {
        "test",
        "tests",
        "fixture",
        "fixtures",
        "example",
        "examples",
        "docs",
        "doc",
        "vendor",
        "third_party",
        "node_modules",
        "dist",
        "build",
        "coverage",
        "generated",
        "snapshot",
        "snapshots",
        "i18n",
        "locale",
        "locales",
    }
    return next((part for part in parts if part in known), "other")


def render_assessment_report_markdown(report: Mapping[str, Any]) -> str:
    """Render the report using only the assessment projection fields."""
    lines = [
        "# Assessment report",
        "",
        str(report.get("scope_statement") or HONEST_SCOPE_STATEMENT),
        "",
        "## Fix these first",
        "",
    ]
    fixes = report.get("fix_list") or []
    for index, item in enumerate(fixes[:10], 1):
        lines.extend(_render_item(index, item))
    if len(fixes) > 10:
        lines.append(f"{len(fixes) - 10} additional fix items are available in the full report.")
    if not fixes:
        lines.append("No items are currently ranked for fixing.")
    lines.extend(["", "## Verify before changing", ""])
    checks = report.get("check_before_changing") or []
    for index, item in enumerate(checks, 1):
        lines.extend(_render_item(index, item))
    if not checks:
        lines.append("No items need an intent check before changing.")
    low_count = int((report.get("low_risk_summary") or {}).get("items", 0))
    lines.extend(
        [
            "",
            f"## Low risk and suppressed ({low_count} items, by reason)",
            "",
            "<details><summary>Expand low-risk and suppressed items</summary>",
            "",
        ]
    )
    for reason_code, count in (report.get("low_risk_summary") or {}).get("by_reason", {}).items():
        lines.append(f"- {reason_code}: {count}")
    if (report.get("low_risk_summary") or {}).get("by_reason"):
        lines.append("")
    for item in report.get("no_action_needed") or []:
        where = _render_locations(item.get("locations") or [])
        count = int(item.get("count", 1) or 1)
        lines.append(f"- **{item['headline']}** — {count} finding(s) at {where}: {item['reason']}")
    lines.extend(["", "</details>", ""])
    partition = report.get("triage_partition") or {}
    audit = report.get("suppression_audit") or {}
    lines.extend(
        [
            "## Triage audit",
            "",
            f"Original findings: {partition.get('unfiltered_findings', 'unknown')}; "
            f"partitioned findings: {partition.get('partition_total', 'unknown')}; "
            f"demoted findings: {audit.get('demoted_findings', 'unknown')}.",
            "",
        ]
    )
    for item in audit.get("by_reason_rule_path") or []:
        lines.append(
            f"- {item.get('reason_code')} · {item.get('rule_id')} · "
            f"{item.get('path_pattern')}: {item.get('count')} finding(s)"
        )
    if not audit.get("by_reason_rule_path"):
        lines.append("No findings were demoted from the fix-first bucket.")
    not_covered = report.get("not_covered") or []
    if not_covered:
        lines.extend(["", "## NOT COVERED", ""])
        for item in not_covered:
            lines.append(
                f"- {item.get('title', 'Check')}: {item.get('note', 'Not assessed by this scan.')}"
            )
            for command in item.get("commands", []):
                lines.append(f"  - `{command}`")
    controls_inventory = report.get("controls_inventory") or []
    if controls_inventory:
        lines.extend(["", "## SUPABASE EDGE FUNCTION CONTROLS", ""])
        for inventory in controls_inventory:
            lines.append(f"### {inventory.get('function', 'Function')}")
            for control, state in (inventory.get("controls") or {}).items():
                lines.append(f"- {control}: {state}")
    result = "\n".join(lines).strip() + "\n"
    return _FILLER.sub("", result)


def _render_item(index: int, item: Mapping[str, Any]) -> list[str]:
    extra = ", ".join(item.get("also_matched") or [])
    headline = str(item.get("headline") or "Code assessment item")
    lines = [f"{index}. **{headline}**" + (f" (also matched: {extra})" if extra else "")]
    for problem in item.get("problems") or [item]:
        where = _render_locations(problem.get("locations") or item.get("locations") or [])
        fix = "; ".join(str(step) for step in problem.get("fix_steps") or [])
        verify = "; ".join(str(step) for step in problem.get("verify_steps") or [])
        lines.extend(
            [
                f"   - Finding: {problem.get('headline')}",
                f"     - Where: {where}",
                f"     - Why it matters: {problem.get('why_it_matters')}",
                "     - Confidence: "
                f"{problem.get('confidence')} — {problem.get('confidence_explanation')}",
                f"     - Fix: {fix}",
                f"     - Verify: {verify}",
                f"     - Effort: {problem.get('effort')}",
            ]
        )
    return lines


def _render_locations(locations: Sequence[Mapping[str, Any]]) -> str:
    rendered = []
    for location in locations:
        file = str(location.get("file") or "unknown")
        lines = sorted({int(line) for line in location.get("line_numbers", [])})
        suffix = ",".join(str(line) for line in lines) if lines else "?"
        rendered.append(f"{file}:{suffix}")
    return ", ".join(rendered) or "Location unavailable"
