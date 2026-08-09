"""Tests for validator.py — the shared rl-profile validator."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
import validator as pv  # noqa: E402


def _valid():
    """A minimal valid profile: bare assessments, empty optional sections."""
    return {
        "schema": 1,
        "configuration": {"policy": {
            "assessments": {c: {"ignored": False} for c in pv.ASSESS_CATS},
            "governance": {"community": {"min_package_age": 90, "min_version_age": 7,
                                         "allow": [], "block": []}},
            "acceptance": {},
            "overrides": {},
        }},
    }


class TestValidateProfile:
    def test_minimal_valid(self):
        assert pv.validate_profile(_valid()) == []

    def test_wrapped_form(self):
        assert pv.validate_profile({"rl-profile": _valid()}) == []

    def test_not_an_object(self):
        assert pv.validate_profile("nope")

    def test_bad_schema(self):
        d = _valid()
        d["schema"] = 2
        assert any("schema must be 1" in e for e in pv.validate_profile(d))

    def test_missing_policy(self):
        assert any("policy" in e for e in pv.validate_profile({"schema": 1, "configuration": {}}))

    def test_bare_assessments_ok(self):
        # detection severities omitted -> valid (scanner default applies)
        d = _valid()
        d["configuration"]["policy"]["assessments"]["vulnerabilities"] = {"ignored": False}
        assert pv.validate_profile(d) == []

    def test_bad_severity(self):
        d = _valid()
        d["configuration"]["policy"]["assessments"]["tampering"] = {"ignored": False, "ml_hunting": "boom"}
        assert any("severit" in e for e in pv.validate_profile(d))

    def test_all_ignored(self):
        d = _valid()
        for c in pv.ASSESS_CATS:
            d["configuration"]["policy"]["assessments"][c]["ignored"] = True
        assert any("ignore all six" in e for e in pv.validate_profile(d))

    def test_wrong_types(self):
        d = _valid()
        d["configuration"]["policy"]["governance"]["community"]["min_package_age"] = "ninety"
        assert any("non-negative integer" in e for e in pv.validate_profile(d))

    def test_override_problems(self):
        d = _valid()
        d["configuration"]["policy"]["overrides"] = {"BADID": {"blocker": "maybe"}}
        errs = pv.validate_profile(d)
        assert any("not a valid policy code" in e for e in errs)
        assert any("blocker must be pass or fail" in e for e in errs)
        assert any("needs a reason" in e for e in errs)
        assert any("needs an author" in e for e in errs)

    def test_valid_override(self):
        d = _valid()
        d["configuration"]["policy"]["overrides"] = {"SQ14101": {
            "enabled": False, "blocker": "fail", "apply_to": ["any"],
            "audit": {"author": "a@b.com", "reason": "ok", "timestamp": "2026-01-01T00:00:00+00:00"}}}
        assert pv.validate_profile(d) == []

    def test_valid_th_override(self):
        # The scanner honors TH overrides (verified live) -> a TH key is valid, like SQ.
        d = _valid()
        d["configuration"]["policy"]["overrides"] = {"TH15104": {
            "enabled": False, "blocker": "pass", "apply_to": ["any"],
            "audit": {"author": "a@b.com", "reason": "ok", "timestamp": "2026-01-01T00:00:00+00:00"}}}
        assert pv.validate_profile(d) == []

    def test_cve_override_key_rejected(self):
        # Only CVE ids can't be overridden.
        d = _valid()
        d["configuration"]["policy"]["overrides"] = {"CVE-2024-56171": {
            "enabled": False, "blocker": "pass", "apply_to": ["any"],
            "audit": {"author": "a@b.com", "reason": "ok", "timestamp": "2026-01-01T00:00:00+00:00"}}}
        assert any("not a valid policy code" in e for e in pv.validate_profile(d))

    def test_bad_purl_and_missing_author(self):
        d = _valid()
        d["configuration"]["policy"]["governance"]["community"]["allow"] = [{"pattern": "notapurl"}]
        errs = pv.validate_profile(d)
        assert any("not a valid package URL" in e for e in errs)
        assert any("needs an author" in e for e in errs)

    def test_valid_allow_rule(self):
        d = _valid()
        d["configuration"]["policy"]["governance"]["community"]["allow"] = [
            {"pattern": "pkg:pypi/requests@*", "audit": {"author": "a@b.com"}}]
        assert pv.validate_profile(d) == []

    def test_acceptance_needs_statement_and_author(self):
        d = _valid()
        d["configuration"]["policy"]["acceptance"] = {"vulnerabilities": [{"statement": "", "audit": {}}]}
        errs = pv.validate_profile(d)
        assert any("empty" in e for e in errs)
        assert any("needs an author" in e for e in errs)

    def test_governance_acceptance_category_allowed(self):
        # governance blocks (freshness gate etc.) can be accepted -> 'governance' is a valid
        # acceptance category (even though it is not an assessment category)
        d = _valid()
        d["configuration"]["policy"]["acceptance"] = {"governance": [
            {"statement": "We accept fresh-version tooling.", "audit": {"author": "a@b.com"}}]}
        assert pv.validate_profile(d) == []

    def test_governance_not_an_assessment_category(self):
        # but governance is NOT a valid *assessment* category
        d = _valid()
        d["configuration"]["policy"].setdefault("assessments", {})["governance"] = {"ignored": True}
        assert any("assessment category" in e for e in pv.validate_profile(d))

    def test_modeling_string_ok(self):
        d = _valid()
        d["configuration"]["policy"]["modeling"] = "Internal tool; config is operator-controlled."
        assert pv.validate_profile(d) == []

    def test_modeling_empty_string_ok(self):
        d = _valid()
        d["configuration"]["policy"]["modeling"] = ""
        assert pv.validate_profile(d) == []

    def test_modeling_non_string_rejected(self):
        d = _valid()
        d["configuration"]["policy"]["modeling"] = {"deployment": "internal"}
        assert any("modeling must be a string" in e for e in pv.validate_profile(d))

    def test_bundled_profiles_validate_if_present(self):
        spec = importlib.util.find_spec("rlprotect")
        if spec is None or not spec.submodule_search_locations:
            pytest.skip("rlprotect not installed")
        base = Path(spec.submodule_search_locations[0])
        for name in ("rl-oss-minimum.json", "rl-oss-baseline.json", "rl-oss-hardened.json"):
            f = base / name
            if f.exists():
                assert pv.validate_profile(json.loads(f.read_text(encoding="utf-8"))) == [], name


class TestCli:
    def _run(self, *args):
        return subprocess.run([sys.executable, str(SCRIPTS_DIR / "validator.py"), *args],
                              capture_output=True, text=True)

    def test_cli_valid(self, tmp_path):
        p = tmp_path / "ok.json"
        p.write_text(json.dumps({"rl-profile": _valid()}), encoding="utf-8")
        r = self._run(str(p))
        assert r.returncode == 0 and "valid" in r.stdout

    def test_cli_invalid(self, tmp_path):
        d = _valid()
        d["configuration"]["policy"]["assessments"]["malware"]["ignored"] = "yes"
        p = tmp_path / "bad.json"
        p.write_text(json.dumps(d), encoding="utf-8")
        r = self._run(str(p))
        assert r.returncode == 1 and "INVALID" in r.stderr

    def test_cli_usage_without_arg(self):
        r = self._run()
        assert r.returncode == 2 and "usage" in r.stderr
