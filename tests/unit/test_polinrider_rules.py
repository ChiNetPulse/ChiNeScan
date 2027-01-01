from __future__ import annotations

from pathlib import Path

from chinescan.core.orchestration.code_scan import BuiltinRuleScanner, CodeScanService, ScanBounds
from chinescan.core.polinrider_rules import (
    IOC_UPDATED_AT,
    RULESET_VERSION,
    match_polinrider_file,
)
from chinescan.core.triage import triage_finding


def _rule_ids(relative_path: str, content: bytes) -> set[str]:
    return {hit.rule_id for hit in match_polinrider_file(relative_path, content)}


def test_shared_rules_find_inert_behavior_fixtures(tmp_path: Path) -> None:
    vscode = tmp_path / ".vscode"
    vscode.mkdir()
    tasks = vscode / "tasks.json"
    tasks.write_text(
        '{"tasks":[{"label":"inert fixture","runOptions":{"runOn":"folderOpen"}}]}',
        encoding="utf-8",
    )
    assert "POLINRIDER-FOLDEROPEN-TASK" in _rule_ids(
        ".vscode/tasks.json", tasks.read_bytes()
    )

    padded = b"/* inert note */" + b" " * 256 + b"/* tail marker */"
    assert "POLINRIDER-PADDED-TAIL" in _rule_ids("next.config.js", padded)

    loader_notes = (
        b"// fixture notes: fetch('/example.invalid/resource'); "
        b"eval('inert marker only')"
    )
    assert "POLINRIDER-LOADER-CHAIN" in _rule_ids("src/loader.js", loader_notes)

    for relative, content in (
        ("assets/one.woff2", b"wOF2 inert fixture eval('marker')"),
        ("assets/two.llf", b"font fixture child_process marker"),
    ):
        assert "POLINRIDER-FAKE-FONT" in _rule_ids(relative, content)

    script_notes = (
        b"REM inert transcript: git commit --amend\r\n"
        b"REM inert transcript: git push --force\r\n"
    )
    assert "POLINRIDER-AMEND-FORCE-PUSH-SCRIPT" in _rule_ids(
        "scripts/history-notes.bat", script_notes
    )
    assert "POLINRIDER-AUTO-PUSH-SCRIPT" in _rule_ids(
        "scripts/" + "temp_auto_push" + ".bat", b"REM inert fixture\r\n"
    )


def test_versioned_ioc_values_are_matched_as_inert_text() -> None:
    wallets = (
        "0x" + "3b1574417524c11a" + "7403c4b232CAcBb3" + "20CceBC6",
        "0x" + "1eEf0849EDa15d87f" + "64e51C73C8442Cf3" + "c8bCEF3",
        "0x" + "a322E5f3D311D308" + "0e6f0121063e9aDC" + "2490Ef1a",
        "0x" + "a56f613D8E5339F7" + "99B38E2b2c4B2D07" + "f811e019",
    )
    for wallet in wallets:
        assert "POLINRIDER-IOC-WALLET" in _rule_ids("notes.txt", wallet.encode("ascii"))
    wallet_hit = next(
        hit
        for hit in match_polinrider_file("notes.txt", wallets[0].encode("ascii"))
        if hit.rule_id == "POLINRIDER-IOC-WALLET"
    )
    assert f"ioc-version:{RULESET_VERSION}" in wallet_hit.tags
    assert f"ioc-updated:{IOC_UPDATED_AT}" in wallet_hit.tags

    for address in ("95.135.181." + "84", "95.135.181." + "151"):
        assert "POLINRIDER-IOC-IP" in _rule_ids("notes.txt", address.encode("ascii"))
    for suffix in ("cls", "ls"):
        path = "/" + "0x" + "/" + suffix
        assert "POLINRIDER-IOC-C2-PATH" in _rule_ids("notes.txt", path.encode("ascii"))


def test_static_rule_false_positive_cases_and_self_source() -> None:
    assert not _rule_ids(
        ".vscode/tasks.json",
        b'{"tasks":[{"runOptions":{"runOn":"default"}}]}',
    )
    assert not _rule_ids("assets/normal.woff2", b"wOF2\x00\x01ordinary font bytes")
    assert not _rule_ids("README.md", b"/* note */" + b" " * 300 + b"tail")
    assert not _rule_ids(
        "scripts/history-notes.bat", b"REM git commit --amend appears in documentation only\r\n"
    )

    far_apart = b"// fetch('/example.invalid/resource')" + b" " * 8500 + b"// eval('fixture')"
    assert "POLINRIDER-LOADER-CHAIN" not in _rule_ids("src/notes.js", far_apart)

    import chinescan.core.polinrider_rules as rule_pack

    source = Path(rule_pack.__file__).resolve()
    source_bytes = source.read_bytes()
    assert match_polinrider_file(source.name, source_bytes) == ()
    assert match_polinrider_file(source.name, source_bytes, absolute_path=source) == ()


def test_triage_preserves_polinrider_hits_in_nonproduction_paths() -> None:
    for path in (
        "tests/fixtures/tasks.json:4",
        "vendor/package/index.js:20",
        "utils/loader.py:8",
    ):
        result = triage_finding(
            {
                "rule_id": "POLINRIDER-LOADER-CHAIN",
                "severity": "high",
                "confidence": "possible",
                "verdict": "lead",
                "location": path,
                "evidence": "pattern_match",
            }
        )
        assert result["severity"] == "high"
        assert result["confidence"] == "possible"
        assert result["bucket"] == "worth_fixing"


def test_code_assessment_ignores_gitignore_for_shared_rules_and_scans_long_lines(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    (root / ".vscode").mkdir(parents=True)
    (root / "src").mkdir()
    (root / "assets").mkdir()
    (root / ".gitignore").write_text("*\n", encoding="utf-8")
    (root / ".vscode" / "tasks.json").write_text(
        '{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}', encoding="utf-8"
    )
    (root / "src" / "long.js").write_text(
        " " * 11_000 + "/* inert tail marker */", encoding="utf-8"
    )
    (root / "src" / "index.php").write_text(
        "<?php /* inert */" + " " * 256 + "/* tail marker */", encoding="utf-8"
    )
    (root / "scripts.bat").write_text(
        "REM git commit --amend\r\nREM git push --force\r\n", encoding="utf-8"
    )
    (root / "assets" / "font.woff2").write_bytes(b"wOF2 eval('inert marker')")
    (root / "assets" / "font.llf").write_bytes(b"child_process inert marker")

    service = CodeScanService(
        [BuiltinRuleScanner(ScanBounds(max_files=100, max_total_bytes=1_000_000))]
    )
    result = service.scan(root)
    rule_ids = {finding.rule_id for finding in result.findings}
    assert {
        "POLINRIDER-FOLDEROPEN-TASK",
        "POLINRIDER-PADDED-TAIL",
        "POLINRIDER-FAKE-FONT",
        "POLINRIDER-AMEND-FORCE-PUSH-SCRIPT",
    } <= rule_ids
    assert result.coverage is not None
    assert result.coverage.examined["indicator_polinrider_files_scanned"] >= 7
    assert not any(gap.code == "code_line_too_long" for gap in result.coverage.gaps)
