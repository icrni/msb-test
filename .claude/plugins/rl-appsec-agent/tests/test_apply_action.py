"""Tests for apply-action.py (deterministic accept/downgrade mechanics) and the shared
safe_category helper. apply-action.py stamps the plan via plan.py and writes the
validator-gated rl-profile, so the watch-loop agent doesn't hand-build any of it."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
MANIFEST = "11111111-1111-1111-1111-111111111111"
_ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}

REPORT = {
    "analysis": {"schema": 1, "timestamp": "2026-05-08T12:00:00+00:00", "report": {"packages": [
        {"purl": "pkg:pypi/lxml@6.1.0", "analysis": {
            "recommendation": "REJECT",
            "assessment": {"vulnerabilities": {"status": "fail", "count": 1, "label": "1", "override": None}},
            "vulnerabilities": {"CVE-2024-56171": {"summary": "UAF.", "cvss": {"version": 3, "baseScore": 9.8},
                                                   "exploit": ["EXISTS"]}},
            "policy": {
                "governance": [{"status": "blocked", "reason": "Version published 3 day(s) ago"}],
                "violations": {
                    "SQ14125": {"status": "warning", "description": "CFG.", "violations": 7, "override": None},
                    "SQ34101": {"status": "fail", "description": "Secrets.", "violations": 1, "override": None},
                    # collected (catalogue carries a tier) but GATE passed -> effective pass -> NOT displayed
                    "SQ14127": {"status": "pass", "description": "Long-jump mitigation.", "violations": 0, "override": None}}}}},
    ]}}
}


def _run(script, *args):
    cmd = [sys.executable, str(SCRIPTS / script), *[str(a) for a in args]]
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=_ENV)


def _statuses(plan, purl):
    r = _run("plan.py", "findings", "--plan", plan, "--purl", purl)
    return {f["id"]: f.get("remediation_status") for f in json.loads(r.stdout)}


@pytest.fixture
def plan(tmp_path):
    (tmp_path / "rl-protect.report.json").write_text(json.dumps(REPORT), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("lxml>=6.1.0\n", encoding="utf-8")
    r = _run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
             "--manifest-id", MANIFEST, "--manifest", "requirements.txt")
    assert r.returncode == 0, r.stderr
    return tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"


# --- safe_category -------------------------------------------------------------

def _load_apply_action():
    """apply-action.py has a hyphen -> load it by path for direct function tests."""
    import importlib.util
    sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location("apply_action", SCRIPTS / "apply-action.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSafeCategory:
    def test_maps_catalogue_type_to_safe_bucket(self):
        # keyed on the finding's catalogue `type` (the plan already stores it); the
        # catalogue->SAFE relation is 1:1, so no metadata lookup is needed.
        safe_category = _load_apply_action().safe_category
        assert safe_category("CVE-2024-1", "vulnerability") == "vulnerabilities"
        assert safe_category("GHSA-xxxx", "vulnerability") == "vulnerabilities"
        assert safe_category("SQ14125", "hardening") == "hardening"
        assert safe_category("SQ34101", "secrets") == "secrets"
        assert safe_category("TH17127", "hunting") == "tampering"      # hunting -> tampering
        assert safe_category("SQ99999", "signatures") == "tampering"
        assert safe_category("ZZ9", "licenses") == "licenses"
        assert safe_category("ZZ9", None) == "tampering"               # unknown -> catch-all


# --- accept --------------------------------------------------------------------

class TestAccept:
    def test_stamps_plan_and_writes_profile(self, plan, tmp_path):
        prof = tmp_path / "rl-profile.json"
        r = _run("apply-action.py", "accept", "--plan", plan, "--purl", "pkg:pypi/lxml@6.1.0",
                 "--statement", "trusted XML only", "--reason", "reviewed",
                 "--author", "u@example.com", "--profile", prof)
        assert r.returncode == 0, r.stderr
        out = json.loads(r.stdout)
        assert out["ok"] and out["profile_saved"]
        # plan: the DISPLAYED findings are accepted; the passing (hidden) SQ14127 is left untouched
        st = _statuses(plan, "pkg:pypi/lxml")
        assert st["CVE-2024-56171"] == "accepted_risk" and st["SQ14125"] == "accepted_risk" and st["SQ34101"] == "accepted_risk"
        assert st["SQ14127"] is None                                    # pass/pass -> not displayed -> not accepted
        # profile: acceptance filed under the correct SAFE categories
        doc = json.loads(prof.read_text(encoding="utf-8"))
        assert list(doc.keys()) == ["rl-profile"]                       # canonical wrapper key
        acc = doc["rl-profile"]["configuration"]["policy"]["acceptance"]
        # whole-package accept also clears the governance (freshness) block -> governance rule too
        assert set(acc) == {"vulnerabilities", "hardening", "secrets", "governance"}
        assert acc["hardening"][0]["audit"]["author"] == "u@example.com"
        assert out["governance_accepted"] is True

    def test_accept_syncs_plan_acceptance_meta(self, plan, tmp_path):
        # audit fix B: apply-action's profile save must reload the plan's cached acceptance snapshot
        # (via the shared bridge.save_profile -> reload_profile_meta), threading its own --plan.
        # Previously it used a private copy that skipped the reload, so the triager could read stale
        # rules after an `apply-action accept`.
        prof = tmp_path / "rl-profile.json"
        before = json.loads(_run("plan.py", "acceptance", "--plan", str(plan)).stdout)
        assert "vulnerabilities" not in before                          # no profile at create time
        _run("apply-action.py", "accept", "--plan", plan, "--purl", "pkg:pypi/lxml@6.1.0",
             "--cve", "CVE-2024-56171", "--statement", "trusted XML only", "--reason", "r",
             "--author", "u@example.com", "--profile", prof)
        after = json.loads(_run("plan.py", "acceptance", "--plan", str(plan)).stdout)
        assert after.get("vulnerabilities")                             # profile rule mirrored into the plan

    def test_remediation_is_nested(self, plan, tmp_path):
        # regression: the remediate-batch payload must nest fields under "remediation",
        # else the stamp silently no-ops (the bug that left the plan unstamped).
        prof = tmp_path / "rl-profile.json"
        _run("apply-action.py", "accept", "--plan", plan, "--purl", "pkg:pypi/lxml@6.1.0",
             "--cve", "SQ14125", "--statement", "s", "--reason", "r", "--author", "u@example.com",
             "--profile", prof)
        assert _statuses(plan, "pkg:pypi/lxml")["SQ14125"] == "accepted_risk"

    def test_preserves_existing_profile(self, plan, tmp_path):
        prof = tmp_path / "rl-profile.json"
        prof.write_text(json.dumps({"rl-profile": {"schema": 1, "configuration": {"policy": {
            "assessments": {"vulnerabilities": {"severity": "fail"}}}}}}), encoding="utf-8")
        _run("apply-action.py", "accept", "--plan", plan, "--purl", "pkg:pypi/lxml@6.1.0",
             "--cve", "CVE-2024-56171", "--statement", "s", "--reason", "r", "--author", "u@example.com",
             "--profile", prof)
        pol = json.loads(prof.read_text(encoding="utf-8"))["rl-profile"]["configuration"]["policy"]
        assert pol["assessments"] == {"vulnerabilities": {"severity": "fail"}}   # not clobbered
        assert "vulnerabilities" in pol["acceptance"]

    def test_idempotent_noop(self, plan, tmp_path):
        prof = tmp_path / "rl-profile.json"
        a = ["apply-action.py", "accept", "--plan", str(plan), "--purl", "pkg:pypi/lxml@6.1.0",
             "--statement", "s", "--reason", "r", "--author", "u@example.com", "--profile", str(prof)]
        _run(*a)
        out = json.loads(_run(*a).stdout)        # second run: plan done AND profile rules present
        assert out.get("noop") is True
        assert len(out["already_accepted"]) == 3
        assert out["profile_added"] == []        # deduped — no new statements

    def test_already_accepted_in_plan_still_writes_profile(self, plan, tmp_path):
        # accepting a package already accepted in the plan but missing its profile rule (e.g. after
        # a revert that cleared only the profile) must re-create the rule — plan + profile converge.
        prof = tmp_path / "rl-profile.json"
        a = ["apply-action.py", "accept", "--plan", str(plan), "--purl", "pkg:pypi/lxml@6.1.0",
             "--statement", "s", "--reason", "r", "--author", "u@example.com", "--profile", str(prof)]
        _run(*a)                                          # stamps plan + writes profile
        doc = json.loads(prof.read_text(encoding="utf-8"))
        doc["rl-profile"]["configuration"]["policy"].pop("acceptance", None)   # clear ONLY the profile
        prof.write_text(json.dumps(doc), encoding="utf-8")
        out = json.loads(_run(*a).stdout)                # re-accept: plan already done, profile must be rebuilt
        assert out["stamped"] == []                       # nothing to stamp
        assert out["profile_added"] and out["noop"] is False
        acc = json.loads(prof.read_text(encoding="utf-8"))["rl-profile"]["configuration"]["policy"]["acceptance"]
        assert set(acc) == {"vulnerabilities", "hardening", "secrets", "governance"}

    def test_accept_all_skips_undisplayed_passing_findings(self, plan, tmp_path):
        # accept --all must NOT touch a policy check that passed the gate AND rates 'pass' (collected
        # for the SAFE recompute but never shown in the UI) — only displayed findings get accepted.
        prof = tmp_path / "rl-profile.json"
        out = json.loads(_run("apply-action.py", "accept", "--plan", plan, "--purl", "pkg:pypi/lxml@6.1.0",
                              "--all", "--statement", "s", "--reason", "r", "--author", "u@example.com",
                              "--profile", prof).stdout)
        assert set(out["stamped"]) == {"CVE-2024-56171", "SQ14125", "SQ34101"}   # displayed only
        assert "SQ14127" not in out["stamped"]                                   # hidden passing finding skipped
        assert _statuses(plan, "pkg:pypi/lxml")["SQ14127"] is None

    def test_whole_package_accept_bundles_governance(self, plan, tmp_path):
        # accepting a whole package also accepts its governance (freshness) block + writes a gov rule
        prof = tmp_path / "rl-profile.json"
        out = json.loads(_run("apply-action.py", "accept", "--plan", plan, "--purl", "pkg:pypi/lxml@6.1.0",
                              "--all", "--statement", "trusted", "--reason", "r", "--author", "u@example.com",
                              "--profile", prof).stdout)
        assert out["governance_accepted"] is True
        # the plan's governance block now carries an acceptance overlay
        exp = json.loads(_run("plan.py", "export", "--plan", plan).stdout)["analysis"]["packages"]
        lxml = next(p for p in exp if p["purl"].startswith("pkg:pypi/lxml@"))
        assert all(g.get("acceptance") for g in lxml["governance"] if g.get("status") == "blocked")
        assert "governance" in json.loads(prof.read_text(encoding="utf-8"))["rl-profile"]["configuration"]["policy"]["acceptance"]

    def test_cve_accept_does_not_touch_governance(self, plan, tmp_path):
        # accepting a single finding (--cve) must NOT accept the package's governance block
        prof = tmp_path / "rl-profile.json"
        out = json.loads(_run("apply-action.py", "accept", "--plan", plan, "--purl", "pkg:pypi/lxml@6.1.0",
                              "--cve", "CVE-2024-56171", "--statement", "s", "--reason", "r",
                              "--author", "u@example.com", "--profile", prof).stdout)
        assert out["governance_accepted"] is False
        exp = json.loads(_run("plan.py", "export", "--plan", plan).stdout)["analysis"]["packages"]
        lxml = next(p for p in exp if p["purl"].startswith("pkg:pypi/lxml@"))
        assert not any(g.get("acceptance") for g in lxml["governance"])   # block untouched
        assert "governance" not in json.loads(prof.read_text(encoding="utf-8"))["rl-profile"]["configuration"]["policy"].get("acceptance", {})


# --- downgrade -----------------------------------------------------------------

class TestDowngrade:
    def test_writes_override(self, plan, tmp_path):
        prof = tmp_path / "rl-profile.json"
        r = _run("apply-action.py", "downgrade", "--plan", plan, "--code", "SQ14125",
                 "--blocker", "fail", "--reason", "non-blocking", "--author", "u@example.com",
                 "--profile", prof)
        assert r.returncode == 0, r.stderr
        out = json.loads(r.stdout)
        assert out["needs_rescan"] is True
        ov = json.loads(prof.read_text(encoding="utf-8"))["rl-profile"]["configuration"]["policy"]["overrides"]
        assert ov["SQ14125"]["enabled"] is False and ov["SQ14125"]["blocker"] == "fail"

    def test_writes_th_override(self, plan, tmp_path):
        # The scanner honors TH overrides (verified live) -> a TH code downgrade is written, not rejected.
        prof = tmp_path / "rl-profile.json"
        r = _run("apply-action.py", "downgrade", "--plan", plan, "--code", "TH17127",
                 "--blocker", "fail", "--reason", "r", "--author", "u@example.com", "--profile", prof)
        assert r.returncode == 0, r.stderr
        ov = json.loads(prof.read_text(encoding="utf-8"))["rl-profile"]["configuration"]["policy"]["overrides"]
        assert ov["TH17127"]["enabled"] is False

    def test_rejects_cve_codes(self, plan, tmp_path):
        # Only CVE ids can't be overridden -> accept those instead.
        r = _run("apply-action.py", "downgrade", "--plan", plan, "--code", "CVE-2024-56171",
                 "--reason", "r", "--author", "u@example.com", "--profile", tmp_path / "p.json")
        assert r.returncode != 0
        assert "can't be overridden" in (r.stderr + r.stdout)

    def test_category_resolves_sq_codes(self, plan, tmp_path):
        # --category resolves the package's SQ codes in that SAFE bucket (excludes CVE/TH)
        prof = tmp_path / "rl-profile.json"
        r = _run("apply-action.py", "downgrade", "--plan", plan, "--category", "hardening",
                 "--purl", "pkg:pypi/lxml@6.1.0", "--reason", "r", "--author", "u@example.com",
                 "--profile", prof)
        assert r.returncode == 0, r.stderr
        assert json.loads(r.stdout)["codes"] == ["SQ14125"]
