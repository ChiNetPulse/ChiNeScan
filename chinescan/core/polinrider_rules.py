"""Offline, static PolinRider behavior and indicator rules for repository files."""

from __future__ import annotations

import json
import os
import re
import stat
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from chinescan.core.models.common import Severity

RULESET_NAME = "polinrider-static"
RULESET_VERSION = "2026.11.29.1"
IOC_UPDATED_AT = "2026-11-29"
IOC_SOURCE = (
    "https://labs.cloudsecurityalliance.org/research/"
    "csa-research-note-polinrider-github-repo-poisoning-20261129/"
)

# Keep indicator components separate so scanning this rule module cannot match its own pack.
_WALLET_HEX = (
    "3b1574417524c11a7403c4b232cacbb320ccebc6",
    "1eef0849ed1a15d87f64e51c73c8442cf3c8bcef3",
    "a322e5f3d311d3080e6f0121063e9adc2490ef1a",
    "a56f613d8e5339f799b38e2b2c4b2d07f811e019",
)
_IP_PARTS = (("95", "135", "181", "84"), ("95", "135", "181", "151"))
_PATH_ENDINGS = ("cls", "ls")
_WALLETS = tuple("0x" + item for item in _WALLET_HEX)
_IPS = tuple(".".join(parts) for parts in _IP_PARTS)
_C2_PATHS = tuple("/" + "0x" + "/" + ending for ending in _PATH_ENDINGS)

_BUILD_CONFIG_NAMES = (
    "tailwind.config.",
    "postcss.config.",
    "eslint.config.",
    "next.config.",
    "babel.config.",
    "jest.config.",
    "webpack.config.",
)
_PADDED_TAIL = re.compile(rb"(?m)^[^\r\n]{0,4096}[ \t]{128,}\S")
_NETWORK_USE = re.compile(
    rb"(?i)(?:https?://|\bfetch\s*\(|\baxios\s*\.|\brequests\.(?:get|post)\s*\(|"
    rb"\burlopen\s*\(|eth_gettransaction|ethplorer|publicnode)"
)
_CODE_EXECUTION = re.compile(
    rb"(?i)(?:\b(?:eval|exec)\s*\(|\b(?:spawn|exec)\s*\(|\bsubprocess\b|"
    rb"\bnode\b[^\r\n]{0,48}(?:-e|-i))"
)
_AMEND = re.compile(rb"(?i)git\s+commit\b[^\r\n]{0,256}--amend")
_FORCE_PUSH = re.compile(
    rb"(?i)git\s+push\b[^\r\n]{0,256}(?:--force(?:-with-lease)?|(?<![\w])-f(?![\w]))"
)
_TEMP_AUTO_PUSH_NAME = "temp_auto_push" + ".bat"
_FONT_CODE = re.compile(
    rb"(?i)(?:\beval\s*\(|\bnew\s+function\s*\(|frombase64string\s*\(|"
    rb"child_process|\bsubprocess\b|\bfetch\s*\(|\bwebclient\b)"
)
_RULE_PACK_SOURCE_DATA = Path(__file__).read_bytes()


@dataclass(frozen=True, slots=True)
class RuleHit:
    rule_id: str
    title: str
    severity: Severity
    description: str
    evidence: str
    line: int
    tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TreeBounds:
    max_files: int = 50_000
    max_total_bytes: int = 1_073_741_824
    max_file_bytes: int = 16_777_216
    max_depth: int = 32
    per_file_seconds: float = 2.0
    deadline_seconds: float = 300.0


@dataclass(slots=True)
class TreeScanResult:
    findings: list[tuple[str, RuleHit]] = field(default_factory=list)
    skipped: Counter[str] = field(default_factory=Counter)
    files_scanned: int = 0
    bytes_scanned: int = 0


def match_polinrider_file(
    relative_path: str,
    data: bytes,
    *,
    absolute_path: Path | None = None,
) -> tuple[RuleHit, ...]:
    """Return static PolinRider leads from bytes; never interprets or executes them."""
    if data == _RULE_PACK_SOURCE_DATA or (
        absolute_path is not None and _is_rule_pack_source(absolute_path)
    ):
        return ()

    path = relative_path.replace("\\", "/")
    lower_path = path.casefold()
    name = lower_path.rsplit("/", 1)[-1]
    hits: dict[str, RuleHit] = {}

    if name == "tasks.json" and "/.vscode/" in f"/{lower_path}/":
        try:
            document = json.loads(data.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, RecursionError):
            document = None
        try:
            folder_open = _has_folder_open_task(document)
        except RecursionError:
            folder_open = False
        if folder_open:
            match_at = data.lower().find(b"folderopen")
            hits["POLINRIDER-FOLDEROPEN-TASK"] = _hit(
                "POLINRIDER-FOLDEROPEN-TASK",
                "Editor task runs when the folder opens",
                Severity.HIGH,
                "A VS Code task has a folder-open trigger. Review its command as untrusted text.",
                "runOn=folderOpen",
                _line_number(data, max(0, match_at)),
                "behavior",
            )

    if _padded_tail_candidate(name, data):
        match = _PADDED_TAIL.search(data)
        if match:
            hits["POLINRIDER-PADDED-TAIL"] = _hit(
                "POLINRIDER-PADDED-TAIL",
                "Unusually padded code line",
                Severity.MEDIUM,
                "A code/config line contains a long whitespace run before additional content.",
                "128 or more horizontal whitespace characters before content",
                _line_number(data, match.start()),
                "behavior",
            )

    if _nearby(_NETWORK_USE, _CODE_EXECUTION, data, window=8192):
        hits["POLINRIDER-LOADER-CHAIN"] = _hit(
            "POLINRIDER-LOADER-CHAIN",
            "Network retrieval near dynamic execution",
            Severity.HIGH,
            "Network retrieval and dynamic/process execution indicators occur near each other.",
            "network and execution markers are within 8192 bytes",
            _line_number(data, _first_match_start(_NETWORK_USE, data)),
            "behavior",
        )

    if name.endswith((".woff2", ".llf")) and (
        _FONT_CODE.search(data) or data.startswith((b"MZ", b"\x7fELF"))
    ):
        match = _FONT_CODE.search(data)
        hits["POLINRIDER-FAKE-FONT"] = _hit(
            "POLINRIDER-FAKE-FONT",
            "Code-like content in a font-named file",
            Severity.HIGH,
            "A font-named asset contains script/process markers or an executable signature.",
            "font asset contains code-like or executable markers",
            _line_number(data, match.start() if match else 0),
            "behavior",
        )

    if name == _TEMP_AUTO_PUSH_NAME:
        hits["POLINRIDER-AUTO-PUSH-SCRIPT"] = _hit(
            "POLINRIDER-AUTO-PUSH-SCRIPT",
            "Auto-push batch script name",
            Severity.HIGH,
            (
                "A batch file uses a reported PolinRider auto-push script name; "
                "inspect it as untrusted text."
            ),
            name,
            1,
            "behavior",
        )

    if _nearby(_AMEND, _FORCE_PUSH, data, window=8192):
        hits["POLINRIDER-AMEND-FORCE-PUSH-SCRIPT"] = _hit(
            "POLINRIDER-AMEND-FORCE-PUSH-SCRIPT",
            "Commit-amend and force-push commands in one file",
            Severity.HIGH,
            "A file contains both commit amendment and force-push command patterns.",
            "git commit --amend near git push --force",
            _line_number(data, _first_match_start(_AMEND, data)),
            "behavior",
        )

    lowered = data.lower()
    for wallet in _WALLETS:
        match = re.search(rb"(?i)(?<![0-9a-f])" + wallet.encode("ascii") + rb"(?![0-9a-f])", data)
        if match:
            hits["POLINRIDER-IOC-WALLET"] = _hit(
                "POLINRIDER-IOC-WALLET",
                "PolinRider wallet indicator",
                Severity.HIGH,
                f"A wallet indicator from ruleset {RULESET_VERSION} was found.",
                wallet,
                _line_number(data, match.start()),
                "ioc",
                f"ioc-version:{RULESET_VERSION}",
                f"ioc-updated:{IOC_UPDATED_AT}",
            )
            break

    for address in _IPS:
        pattern = rb"(?<![0-9.])" + re.escape(address.encode("ascii")) + rb"(?![0-9.])"
        match = re.search(pattern, data)
        if match:
            hits["POLINRIDER-IOC-IP"] = _hit(
                "POLINRIDER-IOC-IP",
                "PolinRider infrastructure indicator",
                Severity.HIGH,
                f"A time-bound IP indicator from ruleset {RULESET_VERSION} was found.",
                address,
                _line_number(data, match.start()),
                "ioc",
                f"ioc-version:{RULESET_VERSION}",
                f"ioc-updated:{IOC_UPDATED_AT}",
                "ioc-time-bound",
            )
            break

    for c2_path in _C2_PATHS:
        match = lowered.find(c2_path.encode("ascii"))
        if match >= 0:
            hits["POLINRIDER-IOC-C2-PATH"] = _hit(
                "POLINRIDER-IOC-C2-PATH",
                "PolinRider retrieval path indicator",
                Severity.HIGH,
                (
                    f"A reported PolinRider stage-retrieval path from ruleset "
                    f"{RULESET_VERSION} was found."
                ),
                c2_path,
                _line_number(data, match),
                "ioc",
                f"ioc-version:{RULESET_VERSION}",
                f"ioc-updated:{IOC_UPDATED_AT}",
            )
            break

    return tuple(hits.values())


def scan_tree(
    root: Path, bounds: TreeBounds, control: object | None = None
) -> TreeScanResult:
    """Scan every safe regular file, independent of suffix and .gitignore rules."""
    result = TreeScanResult()
    started = time.monotonic()
    deadline = started + bounds.deadline_seconds
    stack: list[tuple[Path, int]] = [(root, 0)]
    stop = False
    files_seen = 0

    while stack and not stop:
        if control is not None:
            control.check_cancelled()  # type: ignore[attr-defined]
        if time.monotonic() >= deadline:
            result.skipped["deadline"] += len(stack)
            break
        directory, depth = stack.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if control is not None:
                        control.check_cancelled()  # type: ignore[attr-defined]
                    if time.monotonic() >= deadline:
                        result.skipped["deadline"] += 1 + len(stack)
                        stop = True
                        break
                    path = Path(entry.path)
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        result.skipped["unavailable"] += 1
                        continue
                    if entry.is_symlink() or _is_reparse(info):
                        result.skipped["links"] += 1
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        if entry.name.casefold() == ".git":
                            result.skipped["git_history_not_scanned"] += 1
                        elif depth >= bounds.max_depth:
                            result.skipped["depth"] += 1
                        else:
                            stack.append((path, depth + 1))
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        result.skipped["special_file"] += 1
                        continue

                    if files_seen >= bounds.max_files:
                        result.skipped["file_count"] += 1
                        stop = True
                        break
                    files_seen += 1
                    if info.st_size > bounds.max_file_bytes:
                        result.skipped["file_size"] += 1
                        continue
                    if result.bytes_scanned + info.st_size > bounds.max_total_bytes:
                        result.skipped["total_bytes"] += 1
                        continue

                    file_started = time.monotonic()
                    read_aborted = False
                    try:
                        flags = (
                            os.O_RDONLY
                            | getattr(os, "O_BINARY", 0)
                            | getattr(os, "O_NOFOLLOW", 0)
                        )
                        descriptor = os.open(path, flags)
                        with os.fdopen(descriptor, "rb") as stream:
                            data = bytearray()
                            while chunk := stream.read(64 * 1024):
                                if control is not None:
                                    control.check_cancelled()  # type: ignore[attr-defined]
                                data.extend(chunk)
                                if len(data) > bounds.max_file_bytes:
                                    result.skipped["file_size"] += 1
                                    data.clear()
                                    read_aborted = True
                                    break
                                if time.monotonic() - file_started > bounds.per_file_seconds:
                                    result.skipped["per_file_time"] += 1
                                    data.clear()
                                    read_aborted = True
                                    break
                        if read_aborted:
                            continue
                        if len(data) != info.st_size:
                            result.skipped["changed_during_scan"] += 1
                            continue
                    except OSError:
                        result.skipped["unavailable"] += 1
                        continue

                    content = bytes(data)
                    result.files_scanned += 1
                    result.bytes_scanned += len(content)
                    relative = path.relative_to(root).as_posix()
                    for hit in match_polinrider_file(relative, content, absolute_path=path):
                        result.findings.append((relative, hit))
        except OSError:
            result.skipped["unavailable"] += 1

    return result


def _has_folder_open_task(document: object) -> bool:
    if isinstance(document, dict):
        for key, value in document.items():
            if (
                key.casefold() == "runon"
                and isinstance(value, str)
                and value.casefold() == "folderopen"
            ):
                return True
            if _has_folder_open_task(value):
                return True
    elif isinstance(document, list):
        return any(_has_folder_open_task(item) for item in document)
    return False


def _padded_tail_candidate(name: str, data: bytes) -> bool:
    suffix = Path(name).suffix.casefold()
    code_suffixes = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".php"}
    code_file = suffix in code_suffixes or any(
        name.startswith(prefix) for prefix in _BUILD_CONFIG_NAMES
    )
    return code_file and _PADDED_TAIL.search(data) is not None


def _nearby(
    first: re.Pattern[bytes],
    second: re.Pattern[bytes],
    data: bytes,
    *,
    window: int,
) -> bool:
    first_matches = iter(first.finditer(data))
    second_matches = iter(second.finditer(data))
    first_match = next(first_matches, None)
    second_match = next(second_matches, None)
    while first_match is not None and second_match is not None:
        delta = first_match.start() - second_match.start()
        if abs(delta) <= window:
            return True
        if delta < 0:
            first_match = next(first_matches, None)
        else:
            second_match = next(second_matches, None)
    return False


def _first_match_start(pattern: re.Pattern[bytes], data: bytes) -> int:
    match = pattern.search(data)
    return match.start() if match else 0


def _line_number(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, max(0, offset)) + 1


def _hit(
    rule_id: str,
    title: str,
    severity: Severity,
    description: str,
    evidence: str,
    line: int,
    *tags: str,
) -> RuleHit:
    return RuleHit(rule_id, title, severity, description, evidence[:200], max(1, line), tuple(tags))


def _is_reparse(info: os.stat_result) -> bool:
    return os.name == "nt" and bool(
        getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def _is_rule_pack_source(path: Path) -> bool:
    try:
        return path.resolve(strict=True) == Path(__file__).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return False
