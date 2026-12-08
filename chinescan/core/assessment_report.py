"""Deterministic, read-only Code Assessment report projection."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from chinescan.core.triage import HONEST_SCOPE_STATEMENT, extract_group_key, triage_finding

_FILLER = re.compile(r"\b(?:requires review|static first-pass evidence only)\b", re.I)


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
        loc = {
            "file": group["file"],
            "line_numbers": sorted({int(line) for line in lines if str(line).isdigit()}),
        }
        if not loc["line_numbers"] and ":" in location:
            path, _, tail = location.rpartition(":")
            if tail.isdigit():
                loc = {"file": path, "line_numbers": [int(tail)]}
        rule = str(finding.get("rule_id") or "UNKNOWN")
        logical_file = group["edge_function"] or group["file"]
        key = (rule, logical_file)
        item = groups.get(key)
        if item is None:
            item = {
                "rule_id": rule,
                "headline": assessment["headline"],
                "severity": assessment["severity"],
                "confidence": assessment["confidence"],
                "bucket": assessment["bucket"],
                "priority_rank": assessment["priority_rank"],
                "why_it_matters": assessment["why_it_matters"],
                "fix_steps": assessment["fix_steps"],
                "verify_steps": assessment["verify_steps"],
                "effort": assessment["effort"],
                "patch_safety": assessment["patch_safety"],
                "locations": [],
                "also_matched": set(),
                "edge_function": group["edge_function"],
            }
            groups[key] = item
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
    for related in by_handler.values():
        distinct = list({id(item): item for item in related}.values())
        if len(distinct) > 1:
            primary = min(distinct, key=lambda item: (item["priority_rank"], item["rule_id"]))
            primary["also_matched"].update(
                item["rule_id"] for item in distinct if item is not primary
            )

    items = [
        {
            **item,
            "also_matched": sorted(item["also_matched"]),
            "locations": sorted(
                item["locations"], key=lambda loc: (loc["file"], loc["line_numbers"])
            ),
        }
        for item in groups.values()
    ]
    items.sort(
        key=lambda item: (item["priority_rank"], item["headline"].casefold(), item["rule_id"])
    )
    low_risk: dict[str, int] = defaultdict(int)
    for item in items:
        if item["bucket"] == "probably_low_risk":
            low_risk[str(item["why_it_matters"])] += 1
    return {
        "scope_statement": HONEST_SCOPE_STATEMENT,
        "fix_list": [item for item in items if item["bucket"] == "worth_fixing"],
        "check_before_changing": [
            item for item in items if item["bucket"] == "verify_before_changing"
        ],
        "no_action_needed": [
            {"reason": reason, "count": count} for reason, count in sorted(low_risk.items())
        ],
        "not_covered": list(not_covered),
        "controls_inventory": list(controls_inventory),
    }


def render_assessment_report_markdown(report: Mapping[str, Any]) -> str:
    """Render the report using only the assessment projection fields."""
    lines = [
        "# Assessment report",
        "",
        str(report.get("scope_statement") or HONEST_SCOPE_STATEMENT),
        "",
        "## FIX LIST",
        "",
    ]
    fixes = report.get("fix_list") or []
    for index, item in enumerate(fixes, 1):
        lines.extend(_render_item(index, item))
    if not fixes:
        lines.append("No items are currently ranked for fixing.")
    lines.extend(["", "## CHECK BEFORE CHANGING", ""])
    checks = report.get("check_before_changing") or []
    for index, item in enumerate(checks, 1):
        lines.extend(_render_item(index, item))
    if not checks:
        lines.append("No items need an intent check before changing.")
    lines.extend(["", "## NO ACTION NEEDED", "", "<details><summary>Low-risk items</summary>", ""])
    for item in report.get("no_action_needed") or []:
        lines.append(f"- {item['reason']} ({item['count']})")
    lines.extend(["", "</details>", "", "## NOT COVERED", ""])
    for item in report.get("not_covered") or []:
        lines.append(
            f"- {item.get('title', 'Check')}: {item.get('note', 'Not assessed by this scan.')}"
        )
        for command in item.get("commands", []):
            lines.append(f"  - `{command}`")
    lines.extend(["", "## SUPABASE EDGE FUNCTION CONTROLS", ""])
    for inventory in report.get("controls_inventory") or []:
        lines.append(f"### {inventory.get('function', 'Function')}")
        for control, state in (inventory.get("controls") or {}).items():
            lines.append(f"- {control}: {state}")
    result = "\n".join(lines).strip() + "\n"
    return _FILLER.sub("", result)


def _render_item(index: int, item: Mapping[str, Any]) -> list[str]:
    locations = item.get("locations") or []
    where = (
        ", ".join(
            f"{loc.get('file')}:"
            f"{','.join(str(line) for line in loc.get('line_numbers', [])) or '?'}"
            for loc in locations
        )
        or "Location unavailable"
    )
    why = str(
        item.get("why_it_matters") or "Review the observed behavior in its application context."
    )
    fix = "; ".join(str(step) for step in item.get("fix_steps") or [])
    verify = "; ".join(str(step) for step in item.get("verify_steps") or [])
    extra = ", ".join(item.get("also_matched") or [])
    headline = str(item.get("headline") or "Code assessment item")
    return [
        f"{index}. **{headline}**" + (f" (also matched: {extra})" if extra else ""),
        f"   - Where: {where}",
        f"   - Why it matters: {why}",
        f"   - Fix: {fix or 'Apply a context-appropriate change.'}",
        f"   - Verify: {verify or 'Run the relevant tests and inspect the behavior.'}",
        f"   - Effort: {item.get('effort', 'M')}",
    ]
