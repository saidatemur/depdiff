"""
Tests for DepDiff – covers parsers, differ, scorer, and CLI integration.
Run with: pytest tests/ -v
"""
import json
import sys
from pathlib import Path

import pytest

# Make sure project root is importable
sys.path.insert(0, str(Path(__file__).parent.parent))

from depdiff.parsers import (
    RequirementsTxtParser,
    PackageLockParser,
    PoetryLockParser,
    detect_and_parse,
    Dependency,
)
from depdiff.differ import diff, ChangeType, DiffEntry
from depdiff.scorer import score_entries, ScoredEntry
from depdiff.vuln_checker import VulnResult, Vulnerability


# ─────────────────────────── helpers ────────────────────────────

FIXTURES = Path(__file__).parent.parent / "fixtures"


def make_dep(name, version, ecosystem="python", integrity=None, resolved=None):
    d = Dependency(name=name, version=version, ecosystem=ecosystem,
                   integrity=integrity, resolved=resolved)
    return d


def make_deps(*pairs, ecosystem="python"):
    result = {}
    for name, version in pairs:
        d = make_dep(name, version, ecosystem=ecosystem)
        result[d.normalized_name()] = d
    return result


# ─────────────────────── Parser tests ────────────────────────────

class TestRequirementsTxtParser:

    def test_parses_simple_requirement(self, tmp_path):
        f = tmp_path / "requirements.txt"
        f.write_text("requests==2.28.0\n")
        deps = RequirementsTxtParser().parse(f)
        assert "requests" in deps
        assert deps["requests"].version == "2.28.0"
        assert deps["requests"].ecosystem == "python"

    def test_parses_hash(self, tmp_path):
        f = tmp_path / "requirements.txt"
        f.write_text("flask==2.2.2 --hash=sha256:aabbccdd1234\n")
        deps = RequirementsTxtParser().parse(f)
        assert deps["flask"].integrity == "sha256:aabbccdd1234"

    def test_ignores_comments_and_flags(self, tmp_path):
        f = tmp_path / "requirements.txt"
        f.write_text("# comment\n-r other.txt\nnumpy==1.23.0\n")
        deps = RequirementsTxtParser().parse(f)
        assert "numpy" in deps
        assert len(deps) == 1

    def test_normalizes_name(self, tmp_path):
        f = tmp_path / "requirements.txt"
        f.write_text("Pillow==9.2.0\n")
        deps = RequirementsTxtParser().parse(f)
        assert "pillow" in deps

    def test_parses_fixture_file(self):
        path = FIXTURES / "python" / "requirements_old.txt"
        deps = RequirementsTxtParser().parse(path)
        assert len(deps) >= 5
        assert "requests" in deps
        assert "flask" in deps


class TestPackageLockParser:

    def test_parses_fixture(self):
        path = FIXTURES / "node" / "package-lock-old.json"
        deps = PackageLockParser().parse(path)
        assert "lodash" in deps
        assert deps["lodash"].version == "4.17.19"
        assert deps["lodash"].ecosystem == "node"

    def test_parses_integrity(self):
        path = FIXTURES / "node" / "package-lock-old.json"
        deps = PackageLockParser().parse(path)
        assert deps["lodash"].integrity is not None

    def test_parses_resolved_url(self):
        path = FIXTURES / "node" / "package-lock-old.json"
        deps = PackageLockParser().parse(path)
        assert "npmjs.org" in deps["lodash"].resolved


class TestDetectAndParse:

    def test_detects_requirements_txt(self, tmp_path):
        f = tmp_path / "requirements.txt"
        f.write_text("boto3==1.26.0\n")
        deps = detect_and_parse(f)
        assert "boto3" in deps

    def test_detects_package_lock(self):
        path = FIXTURES / "node" / "package-lock-old.json"
        deps = detect_and_parse(path)
        assert len(deps) > 0

    def test_raises_on_unknown_file(self, tmp_path):
        f = tmp_path / "something.toml"
        f.write_text("")
        with pytest.raises(ValueError, match="Unsupported"):
            detect_and_parse(f)


# ─────────────────────── Differ tests ────────────────────────────

class TestDiffer:

    def test_detects_added_package(self):
        old = make_deps(("requests", "2.28.0"))
        new = make_deps(("requests", "2.28.0"), ("flask", "2.2.0"))
        entries = diff(old, new)
        added = [e for e in entries if e.change_type == ChangeType.ADDED]
        assert any(e.name == "flask" for e in added)

    def test_detects_removed_package(self):
        old = make_deps(("requests", "2.28.0"), ("flask", "2.2.0"))
        new = make_deps(("requests", "2.28.0"))
        entries = diff(old, new)
        removed = [e for e in entries if e.change_type == ChangeType.REMOVED]
        assert any(e.name == "flask" for e in removed)

    def test_detects_upgrade(self):
        old = make_deps(("requests", "2.28.0"))
        new = make_deps(("requests", "2.31.0"))
        entries = diff(old, new)
        assert entries[0].change_type == ChangeType.UPGRADED

    def test_detects_downgrade(self):
        old = make_deps(("numpy", "1.23.0"))
        new = make_deps(("numpy", "1.21.0"))
        entries = diff(old, new)
        assert entries[0].change_type == ChangeType.DOWNGRADED
        assert entries[0].risk_score >= 50

    def test_detects_hash_change(self):
        old = {"pkg": make_dep("pkg", "1.0.0", integrity="sha256:aaaa")}
        new = {"pkg": make_dep("pkg", "1.0.0", integrity="sha256:bbbb")}
        entries = diff(old, new)
        assert entries[0].change_type == ChangeType.HASH_CHANGED
        assert entries[0].risk_score == 90

    def test_detects_url_change(self):
        old = {"pkg": make_dep("pkg", "1.0.0", resolved="https://registry.npmjs.org/pkg")}
        new = {"pkg": make_dep("pkg", "1.0.0", resolved="https://evil-registry.com/pkg")}
        entries = diff(old, new)
        assert entries[0].change_type == ChangeType.URL_CHANGED

    def test_unchanged_has_zero_score(self):
        old = make_deps(("requests", "2.28.0"))
        new = make_deps(("requests", "2.28.0"))
        entries = diff(old, new)
        assert all(e.risk_score == 0 for e in entries)

    def test_results_sorted_by_risk_desc(self):
        old = make_deps(("a", "1.0.0"), ("b", "2.0.0"))
        # a: downgrade (high risk), b: upgrade (lower risk)
        new = make_deps(("a", "0.5.0"), ("b", "2.1.0"))
        entries = diff(old, new)
        scores = [e.risk_score for e in entries]
        assert scores == sorted(scores, reverse=True)

    def test_typosquat_detection(self):
        old = make_deps(("pillow", "9.0.0"))
        new = make_deps(("pillow", "9.0.0"), ("pilow", "1.0.0"))
        entries = diff(old, new, known_packages=["pillow"])
        pilow_entry = next((e for e in entries if e.name == "pilow"), None)
        assert pilow_entry is not None
        assert len(pilow_entry.typosquat_candidates) > 0

    def test_no_version_change_no_hash_is_unchanged(self):
        old = make_deps(("requests", "2.28.0"))
        new = make_deps(("requests", "2.28.0"))
        entries = diff(old, new)
        assert entries[0].change_type == ChangeType.UNCHANGED

    def test_python_fixture_diff(self):
        old = detect_and_parse(FIXTURES / "python" / "requirements_old.txt")
        new = detect_and_parse(FIXTURES / "python" / "requirements_new.txt")
        entries = diff(old, new)
        changes = [e for e in entries if e.change_type != ChangeType.UNCHANGED]
        assert len(changes) > 0

    def test_node_fixture_diff(self):
        old = detect_and_parse(FIXTURES / "node" / "package-lock-old.json")
        new = detect_and_parse(FIXTURES / "node" / "package-lock-new.json")
        entries = diff(old, new)
        hash_change = [e for e in entries if e.change_type == ChangeType.HASH_CHANGED]
        url_change = [e for e in entries if e.change_type == ChangeType.URL_CHANGED]
        assert len(hash_change) > 0, "Should detect hash change in express"
        assert len(url_change) > 0, "Should detect URL change in axios"


# ─────────────────────── Scorer tests ────────────────────────────

class TestScorer:

    def _make_diff(self, name, change_type, score):
        entry = DiffEntry(
            name=name, ecosystem="python",
            change_type=change_type,
            risk_score=score,
            risk_reasons=[],
        )
        return entry

    def test_critical_label_for_high_score(self):
        entry = self._make_diff("pkg", ChangeType.HASH_CHANGED, 90)
        scored = score_entries([entry], {})
        assert scored[0].risk_level == "CRITICAL"

    def test_low_label_for_low_score(self):
        entry = self._make_diff("pkg", ChangeType.UPGRADED, 10)
        scored = score_entries([entry], {})
        assert scored[0].risk_level == "LOW"

    def test_vuln_increases_score(self):
        entry = self._make_diff("pkg", ChangeType.UPGRADED, 20)
        entry.new_dep = make_dep("pkg", "1.0.0")
        vuln = VulnResult(
            package_name="pkg", version="1.0.0", ecosystem="python",
            vulnerabilities=[
                Vulnerability("CVE-2023-0001", "Buffer overflow", severity="HIGH")
            ]
        )
        scored = score_entries([entry], {"pkg": vuln})
        assert scored[0].final_score > 20

    def test_unchanged_entries_filtered(self):
        entry = self._make_diff("pkg", ChangeType.UNCHANGED, 0)
        scored = score_entries([entry], {})
        assert len(scored) == 0

    def test_to_dict_structure(self):
        entry = self._make_diff("mypkg", ChangeType.ADDED, 40)
        entry.new_dep = make_dep("mypkg", "1.2.3")
        scored = score_entries([entry], {})
        d = scored[0].to_dict()
        assert d["package"] == "mypkg"
        assert "risk_level" in d
        assert "vulnerabilities" in d


# ─────────────────────── CLI integration tests ────────────────────────────

class TestCLI:

    def test_cli_runs_on_python_fixtures(self):
        from cli import main
        old = str(FIXTURES / "python" / "requirements_old.txt")
        new = str(FIXTURES / "python" / "requirements_new.txt")
        with pytest.raises(SystemExit) as exc_info:
            main([old, new, "--no-vuln"])
        # Any exit code is acceptable – just must not crash with exception
        assert exc_info.value.code in (0, 1, 2)

    def test_cli_runs_on_node_fixtures(self):
        from cli import main
        old = str(FIXTURES / "node" / "package-lock-old.json")
        new = str(FIXTURES / "node" / "package-lock-new.json")
        with pytest.raises(SystemExit) as exc_info:
            main([old, new, "--no-vuln"])
        assert exc_info.value.code in (0, 1, 2)

    def test_cli_json_output(self, tmp_path):
        from cli import main
        old = str(FIXTURES / "python" / "requirements_old.txt")
        new = str(FIXTURES / "python" / "requirements_new.txt")
        out = tmp_path / "report.json"
        with pytest.raises(SystemExit):
            main([old, new, "--no-vuln", "--json", str(out)])
        assert out.exists()
        data = json.loads(out.read_text())
        assert "findings" in data
        assert "summary" in data

    def test_cli_error_on_missing_file(self):
        from cli import main
        with pytest.raises(SystemExit) as exc_info:
            main(["nonexistent_old.txt", "nonexistent_new.txt"])
        assert exc_info.value.code == 1

    def test_cli_perf_flag(self):
        from cli import main
        old = str(FIXTURES / "python" / "requirements_old.txt")
        new = str(FIXTURES / "python" / "requirements_new.txt")
        with pytest.raises(SystemExit):
            main([old, new, "--no-vuln", "--perf"])
