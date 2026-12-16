from __future__ import annotations

from pathlib import Path

from chinescan.core.orchestration.code_scan import BuiltinRuleScanner, ScanBounds, detect_project
from chinescan.core.triage import triage_finding


def _scan(root: Path):
    return BuiltinRuleScanner(ScanBounds()).scan_profile(detect_project(root, ScanBounds()))


def _credential() -> str:
    # Synthetic provider-shaped value: never a real credential.
    return "ghp_" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Pq0Rs1Tu2Vw3Xy4"


def test_real_provider_shape_in_test_fixture_stays_high_and_actionable(tmp_path: Path) -> None:
    test_file = tmp_path / "tests" / "fixtures" / "settings_test.py"
    test_file.parent.mkdir(parents=True)
    test_file.write_text(f"API_KEY = '{_credential()}'\n", encoding="utf-8")
    production = tmp_path / "src" / "settings.py"
    production.parent.mkdir()
    production.write_text("API_KEY = load_setting('API_KEY')\n", encoding="utf-8")

    finding = next(item for item in _scan(tmp_path) if item.location.startswith("tests/"))
    result = triage_finding(finding.model_dump(mode="json"))
    assert result["bucket"] == "worth_fixing"
    assert result["severity"] == "high"


def test_test_like_filename_under_src_is_not_demoted_by_filename(tmp_path: Path) -> None:
    source = tmp_path / "src" / "test_auth.ts"
    source.parent.mkdir()
    source.write_text("eval(request.code);\n", encoding="utf-8")

    finding = next(item for item in _scan(tmp_path) if item.rule_id == "DYNAMIC-EVAL")
    triage = triage_finding(finding.model_dump(mode="json"))
    assert triage["bucket"] != "probably_low_risk"
    assert triage["severity"] == "high"


def test_minified_source_with_provider_secret_is_scanned(tmp_path: Path) -> None:
    source = tmp_path / "src" / "bundle.min.js"
    source.parent.mkdir()
    source.write_text(f"const x=1;const API_KEY='{_credential()}';", encoding="utf-8")

    findings = _scan(tmp_path)
    finding = next(item for item in findings if item.rule_id == "HARDCODED-CREDENTIAL")
    assert triage_finding(finding.model_dump(mode="json"))["bucket"] == "worth_fixing"


def test_real_provider_secret_in_env_example_is_scanned(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(f"API_KEY='{_credential()}'\n", encoding="utf-8")

    finding = next(item for item in _scan(tmp_path) if item.rule_id == "HARDCODED-SECRET-SHAPE")
    assert triage_finding(finding.model_dump(mode="json"))["bucket"] == "worth_fixing"


def test_real_provider_secret_in_readme_is_scanned(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(f"Example key: {_credential()}\n", encoding="utf-8")

    finding = next(item for item in _scan(tmp_path) if item.rule_id == "HARDCODED-SECRET-SHAPE")
    assert finding.location.startswith("README.md:")
    assert "provider token shape" in finding.title.casefold()
