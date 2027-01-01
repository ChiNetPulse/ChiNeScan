"""Local project detection, scanner execution, and normalized scan persistence."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Protocol

from pathspec import GitIgnoreSpec

from chinescan.core.assessment_report import build_supabase_controls_inventory
from chinescan.core.models.common import EvidenceKind, ScanVerdict, Severity
from chinescan.core.models.finding import Finding
from chinescan.core.models.investigation import (
    CodeAssessmentSummary,
    CoverageGap,
    CoverageReport,
    Scan,
    Target,
    VibeCodingRisk,
)
from chinescan.core.polinrider_rules import (
    IOC_SOURCE,
    IOC_UPDATED_AT,
    RULESET_VERSION,
    TreeBounds,
    scan_tree,
)
from chinescan.core.storage.repository import Repository
from chinescan.core.verdict import VERDICT_CAVEAT

SOURCE_SUFFIXES = {
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".dart",
    ".kt",
    ".java",
    ".swift",
    ".rs",
    ".c",
    ".cpp",
    ".sql",
    ".yaml",
    ".yml",
    ".xml",
    ".md",
}
_COVERAGE_LANGUAGE = {
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".tsx": "TypeScript",
    ".dart": "Dart",
    ".kt": "Kotlin",
    ".java": "Java",
    ".swift": "Swift",
    ".rs": "Rust",
    ".c": "C",
    ".cpp": "C++",
    ".sql": "SQL",
    ".ts": "TypeScript",
    ".py": "Python",
    ".yaml": "YAML config",
    ".yml": "YAML config",
    ".xml": "XML config",
}
_NOT_ASSESSED = [
    "Language-specific analysis beyond the rule coverage listed per language",
    "Supabase RLS analysis beyond the implemented migration and policy rules",
    "Complete dependency vulnerability coverage beyond the bundled curated offline subset",
    "Cross-file data flow",
    "Git history",
    "Runtime response headers",
]
IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".next",
    "dist",
    "build",
    "out",
    "coverage",
    ".turbo",
    ".vercel",
}
MAX_SOURCE_BYTES = 1_000_000
MAX_SOURCE_FILES = 20_000
MAX_TOTAL_SOURCE_BYTES = 250_000_000
DEFAULT_IGNORED_DIRS = IGNORED_DIRS
LOCKFILES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "pipfile.lock",
    "uv.lock",
    "pdm.lock",
    "cargo.lock",
    "gemfile.lock",
    "composer.lock",
    "go.sum",
}
DEFAULT_EXCLUDED_FILES = {"*.map"}


@dataclass(frozen=True)
class ScanBounds:
    max_files: int = 50_000
    max_total_bytes: int = 1_073_741_824
    max_file_bytes: int = 16_777_216
    max_depth: int = 32
    per_file_seconds: float = 2.0
    job_deadline_seconds: int = 300
    excluded_paths: tuple[str, ...] = ()


@dataclass
class ProjectProfile:
    """Detected local project traits used to describe code scan targets."""

    root: Path
    kinds: tuple[str, ...]
    source_files: tuple[Path, ...]
    skipped_counts: dict[str, int] | None = None
    excluded_counts: dict[str, int] | None = None
    excluded_paths: list[str] | None = None
    env_file_paths: list[Path] | None = None
    files_scanned: int = 0
    bytes_scanned: int = 0
    deadline_at: float | None = None
    framework_hints: tuple[str, ...] = ()


class FindingScanner(Protocol):
    """Adapter boundary shared by local and external finding scanners."""

    name: str

    def scan(self, target: Path) -> list[Finding]: ...


class ScannerError(Exception):
    """Expected scanner execution, availability, or output failure."""


def detect_project(
    target: Path, bounds: ScanBounds | None = None, control: object | None = None
) -> ProjectProfile:
    """Resolve a local project directory and identify source files and manifests."""
    candidate = target.expanduser()
    if _contains_reparse_point(candidate):
        raise ScannerError("Code scan target changed to a link or reparse point.")
    try:
        root = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ScannerError("Target directory does not exist or is inaccessible.") from exc
    if not root.is_dir():
        raise ScannerError("Code scan target must be a local directory.")
    if _contains_reparse_point(root):
        raise ScannerError("Code scan target changed to a link or reparse point.")

    kinds: set[str] = set()
    framework_hints: set[str] = set()
    sources: list[Path] = []

    def walk_error(_: OSError) -> None:
        raise ScannerError("A project directory could not be read; scan aborted.")

    total_bytes = 0
    skipped: dict[str, int] = {}
    excluded: dict[str, int] = {}
    excluded_paths: list[str] = []
    env_file_paths: list[Path] = []
    files_seen = 0
    deadline = time.monotonic() + bounds.job_deadline_seconds if bounds else None
    configured_exclusions = (
        GitIgnoreSpec.from_lines(bounds.excluded_paths)
        if bounds and bounds.excluded_paths
        else None
    )
    ignore_specs: list[tuple[Path, GitIgnoreSpec]] = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False, onerror=walk_error):
        if control is not None:
            control.check_cancelled()  # type: ignore[attr-defined]
        current = Path(directory)
        gitignore = current / ".gitignore"
        if gitignore.is_file():
            try:
                ignore_specs.append(
                    (
                        current,
                        GitIgnoreSpec.from_lines(
                            gitignore.read_text(encoding="utf-8", errors="replace").splitlines()
                        ),
                    )
                )
            except OSError:
                pass
        depth = len(current.relative_to(root).parts)
        retained_dirs: list[str] = []
        for name in sorted(dirnames):
            child = current / name
            relative = child.relative_to(root).as_posix()
            if name.casefold() in DEFAULT_IGNORED_DIRS:
                count = _count_source_files(
                    child, cap=(bounds.max_files if bounds else MAX_SOURCE_FILES)
                )
                _record_exclusion(excluded, excluded_paths, "generated", relative, count)
                continue
            if configured_exclusions and configured_exclusions.match_file(relative + "/"):
                count = _count_source_files(
                    child, cap=(bounds.max_files if bounds else MAX_SOURCE_FILES)
                )
                _record_exclusion(excluded, excluded_paths, "configured", relative, count)
                continue
            retained_dirs.append(name)
        dirnames[:] = retained_dirs
        if bounds and depth >= bounds.max_depth:
            skipped["max_depth"] = skipped.get("max_depth", 0) + len(dirnames)
            dirnames.clear()
        for name in dirnames[:]:
            child = current / name
            if _is_reparse_entry(child):
                skipped["reparse_point"] = skipped.get("reparse_point", 0) + 1
                dirnames.remove(name)
        if bounds and deadline is not None and time.monotonic() >= deadline:
            skipped["job_deadline"] = (
                skipped.get("job_deadline", 0) + len(filenames) + len(dirnames)
            )
            dirnames.clear()
            continue
        names = set(filenames)
        if "pyproject.toml" in names or "requirements.txt" in names or "setup.py" in names:
            kinds.add("python")
        if "package.json" in names or "package-lock.json" in names:
            kinds.add("node")
        _collect_framework_hints(current, root, names, dirnames, framework_hints)
        for name in sorted(filenames):
            if control is not None:
                control.check_cancelled()  # type: ignore[attr-defined]
            path = current / name
            relative = path.relative_to(root).as_posix()
            if name.casefold() == ".gitignore":
                continue
            if name.casefold() in LOCKFILES or any(
                Path(name).match(pattern) for pattern in DEFAULT_EXCLUDED_FILES
            ):
                _record_exclusion(excluded, excluded_paths, "generated", relative, 1)
                continue
            ignored = False
            for base, spec in ignore_specs:
                try:
                    local = path.relative_to(base).as_posix()
                except ValueError:
                    continue
                match = spec.check_file(local)
                if match.include is not None:
                    ignored = match.include
            if ignored:
                _record_exclusion(excluded, excluded_paths, "gitignore", relative, 1)
                continue
            if configured_exclusions and configured_exclusions.match_file(relative):
                _record_exclusion(excluded, excluded_paths, "configured", relative, 1)
                continue
            if (
                name.casefold() == ".env"
                or (
                    name.casefold().startswith(".env.")
                    and name.casefold() not in {".env.example", ".env.sample", ".env.template"}
                )
                or name.casefold() in {".env.example", ".env.sample", ".env.template"}
            ):
                env_file_paths.append(path)
            files_seen += 1
            if bounds and deadline is not None and time.monotonic() >= deadline:
                skipped["job_deadline"] = skipped.get("job_deadline", 0) + 1
                continue
            if bounds and files_seen > bounds.max_files:
                skipped["max_files"] = skipped.get("max_files", 0) + 1
                continue
            is_environment_example = name.casefold() in {
                ".env.example",
                ".env.sample",
                ".env.template",
            }
            if path.suffix.lower() not in SOURCE_SUFFIXES and not is_environment_example:
                continue
            if _is_reparse_entry(path):
                if bounds:
                    skipped["reparse_point"] = skipped.get("reparse_point", 0) + 1
                continue
            try:
                resolved_file = path.resolve(strict=True)
                if os.path.commonpath(
                    (os.path.normcase(str(root)), os.path.normcase(str(resolved_file)))
                ) != os.path.normcase(str(root)):
                    skipped["containment_changed"] = skipped.get("containment_changed", 0) + 1
                    continue
                size = path.stat().st_size
                file_limit = bounds.max_file_bytes if bounds else MAX_SOURCE_BYTES
                if size > file_limit:
                    if bounds:
                        skipped["max_file_bytes"] = skipped.get("max_file_bytes", 0) + 1
                        continue
                    raise ScannerError(
                        "Project contains a source file above the configured 1 MB limit."
                    )
                if bounds and total_bytes + size > bounds.max_total_bytes:
                    skipped["max_total_bytes"] = skipped.get("max_total_bytes", 0) + 1
                    continue
                sources.append(path)
                total_bytes += size
                if not bounds and (
                    len(sources) > MAX_SOURCE_FILES or total_bytes > MAX_TOTAL_SOURCE_BYTES
                ):
                    raise ScannerError("Project exceeds the configured local scan size limits.")
            except OSError:
                continue
    return ProjectProfile(
        root=root,
        kinds=tuple(sorted(kinds)),
        source_files=tuple(sources),
        skipped_counts=skipped,
        excluded_counts=excluded,
        excluded_paths=excluded_paths[:200],
        env_file_paths=env_file_paths,
        files_scanned=len(sources),
        bytes_scanned=total_bytes,
        deadline_at=deadline,
        framework_hints=tuple(sorted(framework_hints)),
    )


def _collect_framework_hints(
    current: Path,
    root: Path,
    names: set[str],
    dirnames: list[str],
    hints: set[str],
) -> None:
    lower_names = {name.casefold(): name for name in names}
    lower_dirs = {name.casefold() for name in dirnames}
    rel_parts = {part.casefold() for part in current.relative_to(root).parts}

    if (
        "pyproject.toml" in lower_names
        or "requirements.txt" in lower_names
        or "setup.py" in lower_names
    ):
        hints.add("python")
    if "package.json" in lower_names or "package-lock.json" in lower_names:
        hints.add("node")
    if "pubspec.yaml" in lower_names:
        hints.add("flutter")
    if "androidmanifest.xml" in lower_names:
        hints.add("android")
    if (
        "supabase" in lower_dirs
        or "supabase" in rel_parts
        or (
            current.name.casefold() == "migrations"
            and any(name.endswith(".sql") for name in lower_names)
        )
    ):
        hints.add("supabase")
    if any(name.startswith("next.config.") for name in lower_names):
        hints.add("nextjs")
    if "package.json" in lower_names:
        try:
            raw_pkg = (current / lower_names["package.json"]).read_bytes()[:256_000]
            pkg = json.loads(raw_pkg.decode("utf-8", errors="replace"))
            if isinstance(pkg, dict):
                raw_deps = pkg.get("dependencies")
                raw_dev = pkg.get("devDependencies")
                deps: dict[str, object] = {}
                if isinstance(raw_deps, dict):
                    deps.update(raw_deps)
                if isinstance(raw_dev, dict):
                    deps.update(raw_dev)
                if "next" in deps:
                    hints.add("nextjs")
        except (OSError, ValueError):
            pass
    for req_name in ("pyproject.toml", "requirements.txt"):
        if req_name in lower_names:
            try:
                text = (
                    (current / lower_names[req_name])
                    .read_bytes()[:256_000]
                    .decode("utf-8", errors="replace")
                )
                if re.search(r"(?<![a-z0-9_-])fastapi(?![a-z0-9_-])", text, re.IGNORECASE):
                    hints.add("fastapi")
            except OSError:
                pass


def _record_exclusion(
    counts: dict[str, int], paths: list[str], reason: str, relative: str, count: int
) -> None:
    counts[reason] = counts.get(reason, 0) + count
    if len(paths) < 200:
        paths.append(f"{relative} — {reason}")


def _count_source_files(directory: Path, *, cap: int) -> int:
    """Count source candidates under an excluded tree without reading file contents."""
    count = 0
    visited_dirs = 0
    for _current, dirnames, filenames in os.walk(directory, followlinks=False):
        visited_dirs += 1
        if visited_dirs > max(cap * 4, 1000):
            break
        dirnames[:] = [name for name in dirnames if name.casefold() not in DEFAULT_IGNORED_DIRS]
        count += sum(Path(name).suffix.lower() in SOURCE_SUFFIXES for name in filenames)
        if count >= cap:
            return cap
    return count


def _contains_reparse_point(path: Path) -> bool:
    """Reject links and Windows reparse points without following them."""
    try:
        absolute = path.absolute()
        current = Path(absolute.anchor)
        for component in absolute.parts[1:]:
            current /= component
            if _is_reparse_entry(current):
                return True
        return False
    except (OSError, RuntimeError, ValueError):
        return True


def _is_reparse_entry(path: Path) -> bool:
    """Check one directory entry for a link or Windows reparse attribute."""
    try:
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            return True
        return os.name == "nt" and bool(
            getattr(metadata, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        )
    except FileNotFoundError:
        return False
    except (OSError, RuntimeError, ValueError):
        return True


def make_finding(
    *,
    target: Path,
    scanner: str,
    rule_id: str,
    title: str,
    severity: Severity,
    category: str = "SAST",
    confidence: str = "POSSIBLE",
    location: str | None = None,
    description: str = "Candidate finding; validate with an analyst.",
    tags: list[str] | None = None,
    evidence: EvidenceKind | None = None,
) -> Finding:
    """Build a schema-valid finding with stable target/rule/location identity."""
    normalized_target = os.path.normcase(str(target.resolve()))
    normalized_location = os.path.normcase(location or "")
    identity = json.dumps(
        [normalized_target, category.upper(), rule_id.strip().lower(), normalized_location],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    fingerprint = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    finding_id = str(uuid.uuid5(uuid.NAMESPACE_URL, fingerprint))
    return Finding(
        finding_id=finding_id,
        title=title,
        description=description,
        severity=severity,
        fingerprint=fingerprint,
        category=category.upper(),
        confidence=confidence,
        scanner=scanner,
        rule_id=rule_id,
        location=location,
        tags=tags or [],
        evidence=evidence,
    )


class BuiltinRuleScanner:
    """Small local-only heuristic ruleset; reads source without executing it."""

    name = "builtin"

    def __init__(self, bounds: ScanBounds | None = None) -> None:
        self.bounds = bounds
        self.vibe_coding_risk: VibeCodingRisk | None = None
        self.coverage: CoverageReport | None = None
        self.metadata: list[dict[str, object]] = [
            {
                "polinrider_ruleset_version": RULESET_VERSION,
                "polinrider_ioc_updated": IOC_UPDATED_AT,
                "polinrider_source": IOC_SOURCE,
            }
        ]

    def scan(self, target: Path) -> list[Finding]:
        return self.scan_profile(detect_project(target, self.bounds))

    def scan_profile(
        self,
        profile: ProjectProfile,
        control: object | None = None,
        on_partial: object | None = None,
    ) -> list[Finding]:
        from chinescan.core.orchestration.code_rules import (
            analyze_source,
            dependency_findings,
            edge_function_findings,
            migration_rls_findings,
            vibe_risk,
        )

        findings: list[Finding] = []
        for env_file in profile.env_file_paths or []:
            if control is not None:
                try:
                    control.check_cancelled()  # type: ignore[attr-defined]
                except Exception:
                    if on_partial is not None:
                        on_partial(findings)  # type: ignore[operator]
                    raise
            relative_env = env_file.relative_to(profile.root).as_posix()
            findings.append(
                make_finding(
                    target=profile.root,
                    scanner=self.name,
                    rule_id="ENV-FILE-PRESENT",
                    title="Environment file may contain secrets",
                    severity=Severity.MEDIUM,
                    confidence="POSSIBLE",
                    location=f"{relative_env}:1",
                    description="An environment file exists in the project. Verify it is ignored and not committed; no contents were read or reported.",  # noqa: E501
                    tags=["heuristic", "manual-review"],
                ).model_copy(
                    update={
                        "source": "builtin",
                        "line_numbers": [1],
                        "remediation": (
                            "Keep real environment files out of version control.\n"
                            "Before: commit .env containing credentials\n"
                            "After: ignore .env and commit a placeholder-only .env.example"
                        ),
                        "cwe_ids": ["CWE-312"],
                        "references": [],
                    }
                )
            )
        scanned_sources: list[Path] = []
        for index, source in enumerate(profile.source_files):
            if control is not None:
                try:
                    control.check_cancelled()  # type: ignore[attr-defined]
                except Exception:
                    if on_partial is not None:
                        on_partial(findings)  # type: ignore[operator]
                    raise
            if profile.deadline_at is not None and time.monotonic() >= profile.deadline_at:
                counts = profile.skipped_counts
                if counts is not None:
                    counts["job_deadline"] = (
                        counts.get("job_deadline", 0) + len(profile.source_files) - index
                    )
                break
            started = time.monotonic()
            try:
                text = source.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                raise ScannerError("A source file could not be read; scan aborted.") from exc
            relative = source.relative_to(profile.root).as_posix()
            scanned_sources.append(source)
            is_test = any(
                part.casefold() in {"test", "tests", "fixture", "fixtures", "__tests__"}
                for part in Path(relative).parts
                if part != Path(relative).name
            )
            findings.extend(analyze_source(profile.root, source, text, is_test=is_test))
            if control is not None:
                try:
                    control.check_cancelled()  # type: ignore[attr-defined]
                except Exception:
                    if on_partial is not None:
                        on_partial(findings)  # type: ignore[operator]
                    raise
            if self.bounds and (
                time.monotonic() - started > self.bounds.per_file_seconds
                or (profile.deadline_at is not None and time.monotonic() >= profile.deadline_at)
            ):
                counts = profile.skipped_counts
                if counts is not None:
                    key = (
                        "job_deadline"
                        if profile.deadline_at and time.monotonic() >= profile.deadline_at
                        else "per_file_seconds"
                    )
                    counts[key] = counts.get(key, 0) + 1
                profile.files_scanned = max(0, profile.files_scanned - 1)
                try:
                    profile.bytes_scanned = max(0, profile.bytes_scanned - source.stat().st_size)
                except OSError:
                    pass
                scanned_sources.pop()
                findings = [
                    item
                    for item in findings
                    if not item.location or not item.location.startswith(relative + ":")
                ]
        profile.source_files = tuple(scanned_sources)
        if control is not None:
            control.check_cancelled()  # type: ignore[attr-defined]
        findings.extend(migration_rls_findings(profile.root))
        if control is not None:
            control.check_cancelled()  # type: ignore[attr-defined]
        findings.extend(edge_function_findings(profile.root))
        if control is not None:
            control.check_cancelled()  # type: ignore[attr-defined]
        findings.extend(dependency_findings(profile.root))
        if control is not None:
            control.check_cancelled()  # type: ignore[attr-defined]
        polin_bounds = self.bounds or ScanBounds()
        polin_deadline = (
            max(0.001, profile.deadline_at - time.monotonic())
            if profile.deadline_at is not None
            else float(polin_bounds.job_deadline_seconds)
        )
        polin_scan = scan_tree(
            profile.root,
            TreeBounds(
                max_files=polin_bounds.max_files,
                max_total_bytes=polin_bounds.max_total_bytes,
                max_file_bytes=polin_bounds.max_file_bytes,
                max_depth=polin_bounds.max_depth,
                per_file_seconds=polin_bounds.per_file_seconds,
                deadline_seconds=polin_deadline,
            ),
            control,
        )
        for relative, hit in polin_scan.findings:
            findings.append(
                make_finding(
                    target=profile.root,
                    scanner="polinrider_static",
                    rule_id=hit.rule_id,
                    title=hit.title,
                    severity=hit.severity,
                    category="MALWARE",
                    confidence="POSSIBLE",
                    location=f"{relative}:{hit.line}",
                    description=hit.description,
                    tags=[
                        "heuristic",
                        "polinrider",
                        f"ruleset:{RULESET_VERSION}",
                        f"ioc-updated:{IOC_UPDATED_AT}",
                        *hit.tags,
                    ],
                    evidence=EvidenceKind.PATTERN_MATCH,
                ).model_copy(update={"line_numbers": [hit.line]})
            )
        self.coverage = CoverageReport(
            examined={
                "polinrider_files_scanned": polin_scan.files_scanned,
                "polinrider_bytes_scanned": polin_scan.bytes_scanned,
            },
            gaps=[
                CoverageGap(
                    code=f"polinrider_{reason}",
                    reason=(
                        "The PolinRider static pass skipped entries at this bound; "
                        "coverage is partial."
                    ),
                    count=count,
                    source="polinrider_static",
                )
                for reason, count in sorted(polin_scan.skipped.items())
                if count
            ],
        )
        if control is not None:
            control.check_cancelled()  # type: ignore[attr-defined]
        self.vibe_coding_risk = vibe_risk(profile)
        return findings


@dataclass
class CodeScanResult:
    """Normalized, deduplicated output and operational metadata for one scan."""

    scan_id: str
    target: str
    project_types: list[str]
    scanners: list[str]
    findings: list[Finding]
    failures: dict[str, str]
    started_at: datetime
    finished_at: datetime
    coverage: CoverageReport | None = None
    verdict: ScanVerdict | None = None
    scan_options: dict[str, str | int | float | bool] | None = None
    code_assessment: CodeAssessmentSummary | None = None

    def summary(self) -> dict[str, object]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "project_types": self.project_types,
            "scanners": self.scanners,
            "finding_count": len(self.findings),
            "severity_counts": counts,
            "failures": self.failures,
            "findings": [finding.model_dump(mode="json") for finding in self.findings],
            "coverage": self.coverage.model_dump(mode="json") if self.coverage else None,
            "code_assessment": (
                self.code_assessment.model_dump(mode="json") if self.code_assessment else None
            ),
            "verdict": self.verdict.value if self.verdict else None,
            "caveat": VERDICT_CAVEAT.get(self.verdict) if self.verdict is not None else None,
            "scan_options": self.scan_options or {},
        }


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Merge duplicate locations and known cross-scanner root causes deterministically."""
    severity_rank = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    confidence_rank = {"INFORMATIONAL": 0, "POSSIBLE": 1, "LIKELY": 2, "CONFIRMED": 3}
    grouped: dict[tuple[str, str], list[Finding]] = {}
    for finding in findings:
        root_cause = _known_root_cause(finding)
        location = (finding.location or "").replace("\\", "/").casefold()
        key = (
            ("root-cause:" + root_cause, location)
            if root_cause and location
            else (
                "fingerprint",
                finding.fingerprint,
            )
        )
        grouped.setdefault(key, []).append(finding)

    merged: list[Finding] = []
    for duplicates in grouped.values():
        canonical = min(
            duplicates,
            key=lambda item: (item.scanner, item.title, item.description),
        )
        severity = max(duplicates, key=lambda item: severity_rank[item.severity]).severity
        confidence = max(
            duplicates,
            key=lambda item: confidence_rank[item.confidence.value],
        ).confidence
        scanners = ",".join(sorted({item.scanner for item in duplicates}))
        tags = sorted({tag for item in duplicates for tag in item.tags})
        contributing_rules = sorted(
            {rule for item in duplicates for rule in [item.rule_id, *item.contributing_rule_ids]}
        )
        affected_locations = sorted(
            {
                location
                for item in duplicates
                for location in [item.location, *item.affected_locations]
                if location
            }
        )
        fingerprint = canonical.fingerprint
        if len(duplicates) > 1 and key[0].startswith("root-cause:"):
            fingerprint = hashlib.sha256(f"{key[0]}|{key[1]}".encode()).hexdigest()
        merged.append(
            canonical.model_copy(
                update={
                    "severity": severity,
                    "confidence": confidence,
                    "scanner": scanners,
                    "tags": tags,
                    "contributing_rule_ids": contributing_rules,
                    "affected_locations": affected_locations,
                    "fingerprint": fingerprint,
                    "finding_id": str(uuid.uuid5(uuid.NAMESPACE_URL, fingerprint)),
                }
            )
        )
    return sorted(merged, key=lambda item: (item.location or "", item.rule_id, item.scanner))


def _known_root_cause(finding: Finding) -> str | None:
    """Map scanner-specific rule names to narrowly defined shared causes."""
    rule = finding.rule_id.casefold().replace("_", "-")
    evidence_text = " ".join((finding.title, finding.description, *finding.tags)).casefold()
    if finding.category.value == "SECRETS" or any(
        marker in rule for marker in ("secret", "credential", "generic-api-key", "gitleaks")
    ):
        return "secret-exposure"
    if "sql-injection" in rule or "sqli" in rule or "sql injection" in evidence_text:
        return "sql-injection"
    if "xss" in rule or "cross-site scripting" in evidence_text or "dangerous-html" in rule:
        return "cross-site-scripting"
    return None


def _coverage_for_project(
    profile: ProjectProfile,
    scanners: list[str],
    failures: dict[str, str],
    bounds: ScanBounds | None = None,
) -> CoverageReport:
    gaps: list[CoverageGap] = []
    symlinks = 0
    unreadable = 0
    languages_detected: dict[str, int] = {}
    files_scanned_by_language: dict[str, int] = {}
    scanned_paths = {path.relative_to(profile.root).as_posix() for path in profile.source_files}
    if not bounds:
        for directory, dirnames, filenames in os.walk(profile.root, followlinks=False):
            dirnames[:] = sorted(name for name in dirnames if name not in IGNORED_DIRS)
            current = Path(directory)
            for name in sorted(filenames):
                path = current / name
                language = _COVERAGE_LANGUAGE.get(path.suffix.casefold())
                if language:
                    languages_detected[language] = languages_detected.get(language, 0) + 1
                    relative_path = path.relative_to(profile.root).as_posix()
                    if relative_path in scanned_paths:
                        files_scanned_by_language[language] = (
                            files_scanned_by_language.get(language, 0) + 1
                        )
                if path.suffix.lower() not in SOURCE_SUFFIXES:
                    continue
                if _is_reparse_entry(path):
                    symlinks += 1
                    continue
                try:
                    if path.stat().st_size > MAX_SOURCE_BYTES:
                        continue
                except OSError:
                    unreadable += 1
    else:
        for path in profile.source_files:
            language = _COVERAGE_LANGUAGE.get(path.suffix.casefold())
            if language:
                languages_detected[language] = languages_detected.get(language, 0) + 1
                files_scanned_by_language[language] = files_scanned_by_language.get(language, 0) + 1
    if symlinks:
        gaps.append(
            CoverageGap(
                code="symlink_skipped",
                reason="Symlinked source files were skipped.",
                count=symlinks,
            )
        )
    if unreadable:
        gaps.append(
            CoverageGap(
                code="unreadable_file", reason="Source files could not be read.", count=unreadable
            )
        )
    for name in sorted(failures):
        gaps.append(
            CoverageGap(
                code="scanner_failed",
                reason="A scanner failed; other scanner results were retained.",
                source=name,
            )
        )
    for reason, count in sorted((profile.skipped_counts or {}).items()):
        if count:
            gaps.append(
                CoverageGap(
                    code=f"bound_{reason}",
                    reason=f"Some files or folders were skipped at the {reason} scan bound.",
                    count=count,
                )
            )
    edge_sources: dict[str, str] = {}
    for path in profile.source_files:
        relative_path = path.relative_to(profile.root).as_posix()
        if not re.search(r"(?:^|/)supabase/functions/[^/]+/index\.ts$", relative_path, re.I):
            continue
        try:
            if path.is_symlink() or path.stat().st_size > MAX_SOURCE_BYTES:
                continue
            edge_sources[relative_path] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    config_text: str | None = None
    config_path = profile.root / "supabase" / "config.toml"
    try:
        if (
            config_path.is_file()
            and not config_path.is_symlink()
            and config_path.stat().st_size <= MAX_SOURCE_BYTES
        ):
            config_text = config_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        config_text = None
    controls_inventory = build_supabase_controls_inventory(edge_sources, config_text)
    return CoverageReport(
        examined={
            "files_scanned": profile.files_scanned,
            "bytes_scanned": profile.bytes_scanned,
            "scanner_count": len(scanners),
        },
        excluded=dict(profile.excluded_counts or {}),
        gaps=gaps,
        languages_detected=languages_detected,
        files_scanned_by_language=files_scanned_by_language,
        language_analyzer_status={
            language: _language_rule_coverage(language) for language in sorted(languages_detected)
        },
        not_assessed=[*_NOT_ASSESSED, _offline_advisory_coverage_note()],
        framework_hints=list(profile.framework_hints),
        controls_inventory=controls_inventory,
    )


def _language_rule_coverage(language: str) -> str:
    """Describe the actual targeted checks and remaining parser/data-flow gaps."""
    statuses = {
        "Python": (
            "Python heuristic rules: subprocess shell use, dynamic evaluation, SQL/API patterns, "
            "secret shapes; no AST or cross-file data flow"
        ),
        "JavaScript": (
            "JavaScript heuristic rules: dynamic evaluation, process execution, SQL, HTML sinks, "
            "API/auth patterns, secret shapes; generic first-pass only for other risks"
        ),
        "TypeScript": (
            "TypeScript heuristic rules plus Deno edge-handler request/auth/service-role checks; "
            "generic first-pass only for unrecognized flows; no inter-file taint analysis"
        ),
        "Dart": (
            "Dart/Flutter checks: provider secret shapes, token storage, certificate callbacks, "
            "sensitive logging; generic first-pass only for other risks; no Dart AST analysis"
        ),
        "SQL": (
            "Supabase migration checks: public CREATE TABLE, RLS enable/disable, "
            "policy create/drop "
            "and permissive policy patterns; generic first-pass only for other SQL risks"
        ),
        "XML config": (
            "Android XML checks: manifest exported components, permissions, intent filters, "
            "cleartext, debuggable, backup, and network-security configuration"
        ),
        "Rust": (
            "Rust generic source-pattern checks; Cargo.lock advisory matches run project-wide; "
            "generic first-pass only for Rust source, with no AST or data-flow analysis"
        ),
        "YAML config": (
            "Generic first-pass only for YAML source; pubspec.yaml dependency names support "
            "project-wide pubspec.lock advisory matching"
        ),
    }
    return statuses.get(
        language,
        "generic first-pass only; no analyzer for this language",
    )


def _offline_advisory_coverage_note() -> str:
    """Expose the bundled advisory snapshot date and age in every code report."""
    database_path = Path(__file__).parents[2] / "data" / "advisories.json"
    try:
        database = json.loads(database_path.read_text(encoding="utf-8"))
        snapshot = date.fromisoformat(str(database["database_date"]))
        age_days = (date.today() - snapshot).days
    except (OSError, ValueError, KeyError, TypeError):
        return "Offline dependency advisory database unavailable or has an invalid date."
    if age_days > 90:
        state = f"STALE by {age_days} days"
    else:
        state = f"{age_days} days old"
    return (
        f"Offline dependency advisory database dated {snapshot.isoformat()} ({state}); "
        "curated subset only, not comprehensive."
    )


class CodeScanService:
    """Run selected local scanners concurrently and persist normalized records."""

    def __init__(
        self,
        scanners: list[FindingScanner],
        repository: Repository | None = None,
        max_workers: int = 3,
        repository_lock: AbstractContextManager[Any] | None = None,
        bounds: ScanBounds | None = None,
        project_id: str | None = None,
    ) -> None:
        self.scanners = scanners
        self.repository = repository
        self.max_workers = max(1, min(max_workers, 8))
        self.repository_lock = repository_lock
        self.bounds = bounds
        self.project_id = project_id

    def scan(
        self,
        target: Path,
        *,
        control: object | None = None,
        scan_id: str | None = None,
        on_partial: object | None = None,
    ) -> CodeScanResult:
        started = datetime.now(UTC)
        scan_id = scan_id or str(uuid.uuid4())
        scanner_names = [scanner.name for scanner in self.scanners]
        try:
            profile = (
                detect_project(target, self.bounds)
                if control is None
                else detect_project(target, self.bounds, control)
            )
        except ScannerError as exc:
            message = str(exc)
            if "1 MB limit" in message:
                gap_code = "file_size_limit"
            elif "scan size limits" in message:
                gap_code = "file_count_or_size_limit"
            else:
                gap_code = "scan_failed"
            failure_info = {"project": message}
            coverage = CoverageReport(
                gaps=[
                    CoverageGap(
                        code=gap_code,
                        reason="Project discovery stopped before files could be scanned.",
                    )
                ]
            )
            if self.repository is not None:
                root = target.expanduser().resolve(strict=False)
                target_id = str(uuid.uuid5(uuid.NAMESPACE_URL, os.path.normcase(str(root))))
                with self.repository_lock if self.repository_lock is not None else nullcontext():
                    self.repository.save(
                        "target",
                        target_id,
                        Target(value=str(root), kind="code").model_dump(mode="json"),
                    )
                    failed_scan = Scan(
                        scan_id=scan_id,
                        target_id=target_id,
                        scanner=",".join(scanner_names) or "none",
                        started_at=started,
                        finished_at=datetime.now(UTC),
                        project_id=self.project_id,
                        status="failed",
                        failures=failure_info,
                        coverage=coverage,
                        verdict=ScanVerdict.SCAN_FAILED,
                    )
                    self.repository.save("scan", scan_id, failed_scan.model_dump(mode="json"))
            raise
        findings: list[Finding] = []
        failures: dict[str, str] = {}
        with ThreadPoolExecutor(
            max_workers=min(self.max_workers, max(1, len(self.scanners)))
        ) as pool:
            tasks = {}
            for scanner in self.scanners:
                if control is not None:
                    control.check_cancelled()  # type: ignore[attr-defined]
                if hasattr(scanner, "scan_profile"):
                    task = pool.submit(scanner.scan_profile, profile, control, on_partial)
                else:
                    task = pool.submit(scanner.scan, profile.root)
                tasks[task] = scanner
            for task in as_completed(tasks):
                if control is not None:
                    control.check_cancelled()  # type: ignore[attr-defined]
                scanner = tasks[task]
                try:
                    findings.extend(task.result())
                except Exception as exc:  # isolate third-party adapters from the scan
                    if on_partial is not None:
                        on_partial(findings)  # type: ignore[operator]
                    if control is not None:
                        control.check_cancelled()  # type: ignore[attr-defined]
                    failures[scanner.name] = (
                        str(exc)
                        if isinstance(exc, ScannerError)
                        else ("Scanner failed unexpectedly.")
                    )

        normalized_findings = deduplicate_findings(findings)
        if on_partial is not None:
            on_partial(normalized_findings)  # type: ignore[operator]
        if control is not None:
            control.check_cancelled()  # type: ignore[attr-defined]
        coverage = _coverage_for_project(profile, scanner_names, failures, self.bounds)
        for scanner in self.scanners:
            scanner_coverage = getattr(scanner, "coverage", None)
            if isinstance(scanner_coverage, CoverageReport):
                coverage.gaps.extend(scanner_coverage.gaps)
                for key, count in scanner_coverage.examined.items():
                    coverage.examined[f"indicator_{key}"] = count
        scan_options: dict[str, str | int | float | bool] = {}
        for scanner in self.scanners:
            metadata = getattr(scanner, "metadata", [])
            if isinstance(metadata, list):
                for index, entry in enumerate(metadata, start=1):
                    if isinstance(entry, dict):
                        for key, value in entry.items():
                            if isinstance(value, (str, int, float, bool)):
                                scan_options[f"indicator_{key}_{index}"] = value
        finished = datetime.now(UTC)
        result = CodeScanResult(
            scan_id=scan_id,
            target=str(profile.root),
            project_types=list(profile.kinds),
            scanners=scanner_names,
            findings=normalized_findings,
            failures=failures,
            started_at=started,
            finished_at=finished,
            coverage=coverage,
            scan_options=scan_options,
        )
        builtin = next(
            (scanner for scanner in self.scanners if isinstance(scanner, BuiltinRuleScanner)), None
        )
        excluded_total = sum((profile.excluded_counts or {}).values())
        result.code_assessment = CodeAssessmentSummary(
            files_scanned=profile.files_scanned,
            files_excluded=excluded_total,
            excluded_paths=list(profile.excluded_paths or []),
            vibe_coding_risk=builtin.vibe_coding_risk if builtin else None,
        )
        coverage_partial = bool(coverage.gaps)
        from chinescan.core.verdict import compute_verdict

        verdict_scan = Scan(
            scan_id=scan_id,
            target_id="pending",
            scanner=",".join(scanner_names) or "none",
            started_at=started,
            finished_at=finished,
            status="partial"
            if failures or coverage_partial or any((profile.skipped_counts or {}).values())
            else "complete",
            failures=failures,
            coverage=coverage,
            code_assessment=result.code_assessment,
        )
        result.verdict = compute_verdict(verdict_scan, normalized_findings)
        if self.repository is not None:
            target_id = str(uuid.uuid5(uuid.NAMESPACE_URL, os.path.normcase(result.target)))
            target_record = Target(value=result.target, kind="code")
            with self.repository_lock if self.repository_lock is not None else nullcontext():
                self.repository.save("target", target_id, target_record.model_dump(mode="json"))
                scan_record = Scan(
                    scan_id=scan_id,
                    target_id=target_id,
                    scanner=",".join(scanner_names) or "none",
                    started_at=started,
                    finished_at=finished,
                    status="partial"
                    if failures or coverage_partial or any((profile.skipped_counts or {}).values())
                    else "complete",
                    project_id=self.project_id,
                    project_types=list(profile.kinds),
                    finding_ids=[finding.finding_id for finding in normalized_findings],
                    failures=failures,
                    coverage=coverage,
                    code_assessment=result.code_assessment,
                    verdict=result.verdict,
                    scan_options=scan_options,
                )
                self.repository.save("scan", scan_id, scan_record.model_dump(mode="json"))
                for finding in normalized_findings:
                    if self.project_id:
                        finding = finding.model_copy(update={"project_id": self.project_id})
                    self.repository.save(
                        "finding", finding.finding_id, finding.model_dump(mode="json")
                    )
        return result
