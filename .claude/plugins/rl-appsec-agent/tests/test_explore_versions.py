"""Tests for explore-versions.py (alternate-version explorer) and the plan.py version_options API."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
_PLAN_PY = SCRIPTS_DIR / "plan.py"
TEST_MANIFEST_ID = "11111111-1111-1111-1111-111111111111"


def _load(name, modname):
    spec = importlib.util.spec_from_file_location(modname, SCRIPTS_DIR / name)
    mod = importlib.util.module_from_spec(spec)
    with patch("sys.stdout"), patch("sys.stderr"):   # both reconfigure at import
        spec.loader.exec_module(mod)
    return mod


_ev = _load("explore-versions.py", "_explore_versions")


# ---------------------------------------------------------------------------
# pure helpers
# ---------------------------------------------------------------------------

class TestPurlAndVersion:
    def test_parse_purl(self):
        assert _ev.parse_purl("pkg:pypi/requests@2.25.0?artifact=x.whl") == ("pypi", "requests", "2.25.0")
        assert _ev.parse_purl("pkg:npm/lodash@4.17.21") == ("npm", "lodash", "4.17.21")
        assert _ev.parse_purl("pkg:gem/rails@7.0.0") == ("gem", "rails", "7.0.0")
        assert _ev.parse_purl("not-a-purl") == ("", "", "")

    def test_parse_purl_decodes_scoped_npm(self):
        # npm scoped packages arrive percent-encoded (%40 = @); the name must be decoded for manifests
        assert _ev.parse_purl("pkg:npm/%40pkgjs/parseargs@0.11.0") == ("npm", "@pkgjs/parseargs", "0.11.0")
        assert _ev.raw_purl_name("pkg:npm/%40pkgjs/parseargs@0.11.0") == "%40pkgjs/parseargs"

    def test_scoped_name_in_npm_manifest(self):
        _, text = _ev.build_manifest("npm", [("@pkgjs/parseargs", "~0.11.0")])
        assert json.loads(text)["dependencies"]["@pkgjs/parseargs"] == "~0.11.0"

    def test_ver_tuple(self):
        assert _ev.ver_tuple("2.25.1") == (2, 25, 1)
        assert _ev.ver_tuple("1.2") == (1, 2, 0)
        assert _ev.ver_tuple("2024.7.4") == (2024, 7, 4)
        assert _ev.ver_tuple("") == (0, 0, 0)

    def test_parse_dt_handles_no_colon_offset(self):
        dt = _ev.parse_dt("2026-05-14T19:25:26+0000")
        assert dt is not None and dt.year == 2026 and dt.month == 5

    def test_parse_dt_always_aware(self):
        # both the offset form and the bare-date fallback must be tz-aware so op_risk can subtract
        # them without a naive/aware TypeError
        aware = _ev.parse_dt("2026-05-14T19:25:26+0000")
        naive_in = _ev.parse_dt("2024-01-01")          # date-only -> assumed UTC
        assert aware.tzinfo is not None and naive_in.tzinfo is not None
        assert (aware - naive_in).days > 0             # would raise if one were naive

    def test_op_risk_mixed_date_forms_no_crash(self):
        # current published as date-only, latest as offset datetime (different parse paths) must not
        # raise and must produce a non-negative days_behind
        r = _ev.op_risk("1.0.0", "2024-01-01", "2.0.0", "2026-05-14T00:00:00+0000")
        assert r["behind"] and r["days_behind"] is not None and r["days_behind"] >= 0


class TestRoleExpr:
    def test_pypi(self):
        assert _ev.role_expr("pypi", "current", "2.25.0") == "==2.25.0"
        assert _ev.role_expr("pypi", "patch", "2.25.3") == "~=2.25.0"
        assert _ev.role_expr("pypi", "minor", "2.25.3") == "~=2.0"
        assert _ev.role_expr("pypi", "latest", "2.25.3") == ""

    def test_npm(self):
        assert _ev.role_expr("npm", "patch", "4.17.21") == "~4.17.0"
        assert _ev.role_expr("npm", "minor", "4.17.21") == "^4.0.0"
        assert _ev.role_expr("npm", "latest", "4.17.21") == "*"

    def test_gem(self):
        assert _ev.role_expr("gem", "patch", "7.1.3") == "~> 7.1.0"
        assert _ev.role_expr("gem", "minor", "7.1.3") == "~> 7.0"
        assert _ev.role_expr("gem", "latest", "7.1.3") == ""


class TestBuildManifest:
    def test_pypi_requirements(self):
        fname, text = _ev.build_manifest("pypi", [("requests", "~=2.25.0"), ("urllib3", "")])
        assert fname == "requirements.txt"
        assert "requests~=2.25.0" in text and "urllib3" in text

    def test_npm_package_json(self):
        fname, text = _ev.build_manifest("npm", [("lodash", "~4.17.0")])
        assert fname == "package.json"
        body = json.loads(text)
        assert body["dependencies"]["lodash"] == "~4.17.0"

    def test_npm_unpinned_becomes_star(self):
        _, text = _ev.build_manifest("npm", [("lodash", "")])
        assert json.loads(text)["dependencies"]["lodash"] == "*"

    def test_gem_gemfile(self):
        fname, text = _ev.build_manifest("gem", [("rails", "~> 7.0"), ("rake", "")])
        assert fname == "Gemfile"
        assert 'gem "rails", "~> 7.0"' in text
        assert 'gem "rake"' in text

    def test_unsupported_ecosystem(self):
        assert _ev.build_manifest("cargo", [("serde", "")]) is None

    def test_probe_manifests_are_always_source_style(self):
        # Lock-file-sourced plans: the explorer derives everything from the plan's package purls and
        # writes its OWN version-expression probe manifests — it never re-reads the scanned file. So
        # its probe manifests must always be source-style (requirements.txt/package.json/Gemfile),
        # never lock files, regardless of whether the plan was created from a poetry.lock /
        # package-lock.json / Gemfile.lock. Locks this invariant in.
        for eco, fname in _ev.MANIFEST_FILE.items():
            assert ".lock" not in fname and "-lock" not in fname, (eco, fname)
        assert set(_ev.MANIFEST_FILE.values()) == {"requirements.txt", "package.json", "Gemfile"}


class TestDiffAggregation:
    def test_resolved_introduced(self):
        diff = {
            "vulnerability_changes": {"fixed": [{"id": "CVE-1"}], "added": [{"id": "CVE-9"}]},
            "policy_violation_changes": {"removed": [{"rule_id": "SQ1"}], "added": [{"rule_id": "SQ9"}]},
        }
        resolved, introduced = _ev._resolved_introduced(diff)
        assert resolved == {"CVE-1", "SQ1"}
        assert introduced == {"CVE-9", "SQ9"}

    def test_empty_diff(self):
        resolved, introduced = _ev._resolved_introduced({})
        assert resolved == set() and introduced == set()


class TestOpRisk:
    def test_behind_major(self):
        r = _ev.op_risk("1.2.3", "2024-01-01T00:00:00+0000", "2.0.0", "2025-01-01T00:00:00+0000")
        assert r["behind"] is True
        assert r["major_behind"] == 1
        assert r["minor_behind"] is None   # cross-major: minor delta undefined
        assert r["days_behind"] >= 360

    def test_behind_patch(self):
        r = _ev.op_risk("2.25.0", None, "2.25.3", None)
        assert r["behind"] is True
        assert r["major_behind"] == 0 and r["minor_behind"] == 0 and r["patch_behind"] == 3

    def test_up_to_date(self):
        r = _ev.op_risk("2.0.0", None, "2.0.0", None)
        assert r["behind"] is False

    def test_no_latest(self):
        r = _ev.op_risk("1.0.0", None, None, None)
        assert r == {"latest": None, "behind": False}


# ---------------------------------------------------------------------------
# plan.py version_options storage API (round-trip via the CLI)
# ---------------------------------------------------------------------------

_MIN_REPORT = {
    "analysis": {
        "schema": 1, "timestamp": "2026-05-08T12:00:00+00:00",
        "report": {"packages": [
            {"purl": "pkg:pypi/requests@2.25.0", "published": "2021-01-01T00:00:00+0000",
             "analysis": {"recommendation": "APPROVE", "assessment": {}, "policy": {"violations": {}},
                          "vulnerabilities": {}}},
        ]},
    }
}


def _plan_cli(*args):
    return subprocess.run([sys.executable, str(_PLAN_PY), *map(str, args)],
                          capture_output=True, text=True, encoding="utf-8")


@pytest.fixture
def plan_path(tmp_path):
    (tmp_path / "rl-protect.report.json").write_text(json.dumps(_MIN_REPORT), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests==2.25.0\n", encoding="utf-8")
    r = _plan_cli("create", "--report", tmp_path / "rl-protect.report.json",
                  "--manifest-id", TEST_MANIFEST_ID)
    assert r.returncode == 0, r.stderr
    return tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"


class TestPlanVersionOptions:
    PURL = "pkg:pypi/requests@2.25.0"
    VO = {"current": {"version": "2.25.0"},
          "candidates": [{"role": "latest", "version": "2.32.3", "resolves": ["CVE-X"],
                          "introduces": [], "residual": [], "counts": {"resolved": 1}}]}
    OPR = {"latest": "2.32.3", "behind": True, "major_behind": 0, "minor_behind": 7}

    def test_set_and_read(self, plan_path):
        r = _plan_cli("set-version-options", "--plan", plan_path, "--manifest", TEST_MANIFEST_ID,
                      "--purl", self.PURL, "--data", json.dumps(self.VO), "--op-risk", json.dumps(self.OPR))
        assert r.returncode == 0, r.stderr
        out = json.loads(_plan_cli("version-options", "--plan", plan_path, "--purl", "requests").stdout)
        assert out[0]["version_options"]["candidates"][0]["version"] == "2.32.3"
        assert out[0]["op_risk"]["behind"] is True

    def test_export_surfaces_fields(self, plan_path):
        _plan_cli("set-version-options", "--plan", plan_path, "--manifest", TEST_MANIFEST_ID,
                  "--purl", self.PURL, "--data", json.dumps(self.VO))
        exported = json.loads(_plan_cli("export", "--plan", plan_path).stdout)
        pkg = exported["analysis"]["packages"][0]
        assert pkg["version_options"]["candidates"][0]["resolves"] == ["CVE-X"]
        assert pkg["op_risk"] is None   # never set -> null

    def test_batch_and_null_clear(self, plan_path):
        # batch write
        entries = [{"manifest_id": TEST_MANIFEST_ID, "purl": self.PURL,
                    "version_options": self.VO, "op_risk": self.OPR}]
        r = _plan_cli("set-version-options-batch", "--plan", plan_path, "--data", json.dumps(entries))
        assert r.returncode == 0, r.stderr
        # explicit null clears version_options but leaves op_risk untouched (key absent)
        clear = [{"manifest_id": TEST_MANIFEST_ID, "purl": self.PURL, "version_options": None}]
        _plan_cli("set-version-options-batch", "--plan", plan_path, "--data", json.dumps(clear))
        out = json.loads(_plan_cli("version-options", "--plan", plan_path, "--purl", "requests").stdout)
        assert out[0]["version_options"] is None
        assert out[0]["op_risk"]["latest"] == "2.32.3"   # untouched

    def test_migration_on_existing_plan(self, plan_path):
        # the create above used the current schema; ensure the columns are queryable
        out = json.loads(_plan_cli("version-options", "--plan", plan_path).stdout)
        assert out and "version_options" in out[0] and "op_risk" in out[0]


class TestCardPayload:
    def test_build_card_merges_resolved_cve_as_fixed(self):
        cand_plan = {"purl": "pkg:npm/x@2.0.0", "recommendation": "APPROVE",
                     "safe_assessment": {"vulnerabilities": {"status": "pass"}},
                     "policy_violations": {}, "governance": [], "indicators": [],
                     "classifications": [], "findings": []}
        current = [
            {"id": "CVE-1", "type": "vulnerability", "assessment": {}, "triage": {"verdict": "CONFIRMED"}},
            {"id": "SQ1", "type": "hardening", "assessment": {}},
        ]
        card = _ev._build_card(cand_plan, "2.0.0", "npm", "x", {"CVE-1", "SQ1"}, current)
        fids = {f["id"]: (f.get("remediation") or {}).get("status") for f in card["findings"]}
        assert fids.get("CVE-1") == "resolved"          # vuln resolved -> merged as FIXED
        assert "SQ1" not in fids                         # policy resolved -> reflected by dicts, not merged
        assert card["safe_assessment"]["vulnerabilities"]["status"] == "pass"
        assert card["recommendation"] == "APPROVE"

    def test_build_card_without_cand_plan(self):
        card = _ev._build_card(None, "2.0.0", "npm", "x", set(), [])
        assert card["purl"] == "pkg:npm/x@2.0.0"
        assert card["recommendation"] == "APPROVE"
        assert card["findings"] == []

    def test_build_card_carries_registry_flags(self):
        # removed/quarantined (pulled from the registry) + report_url flow into the candidate card
        base = {"purl": "pkg:npm/x@3.0.0", "removed": True, "quarantined": False,
                "report_url": "https://secure.software/npm/packages/x/3.0.0"}
        card = _ev._build_card(base, "3.0.0", "npm", "x", set(), [])
        assert card["removed"] is True and card["quarantined"] is False
        assert card["report_url"].endswith("/x/3.0.0")


class TestDeltas:
    def test_deltas_signed(self):
        diff = {"vulnerability_changes": {"added": [1, 2], "fixed": [1]},
                "policy_violation_changes": {"added": [1], "removed": [1, 2, 3]},
                "indicator_changes": {"added": [1, 2, 3], "removed": [1]}}
        assert _ev._deltas(diff) == {"cve_delta": 1, "issue_delta": -2, "behavior_delta": 2}

    def test_deltas_empty(self):
        assert _ev._deltas({}) == {"cve_delta": 0, "issue_delta": 0, "behavior_delta": 0}


_EXPLORE_PY = SCRIPTS_DIR / "explore-versions.py"


class TestRemoveVersion:
    """`explore-versions.py --remove` drops one candidate from a package's switcher (no scan)."""
    PURL = "pkg:pypi/requests@2.25.0"

    def _explore(self, *args):
        return subprocess.run([sys.executable, str(_EXPLORE_PY), *map(str, args)],
                              capture_output=True, text=True, encoding="utf-8")

    def _seed(self, plan_path):
        vo = {"current": {"version": "2.25.0"},
              "candidates": [
                  {"role": "latest", "version": "2.32.3", "counts": {}},
                  {"role": "added", "version": "9.9.9", "counts": {}}]}
        r = _plan_cli("set-version-options", "--plan", plan_path, "--manifest", TEST_MANIFEST_ID,
                      "--purl", self.PURL, "--data", json.dumps(vo))
        assert r.returncode == 0, r.stderr

    def test_remove_drops_candidate(self, plan_path):
        self._seed(plan_path)
        r = self._explore("--plan", plan_path, "--remove", "--purl", self.PURL, "--version", "9.9.9")
        assert r.returncode == 0, r.stderr
        out = json.loads(_plan_cli("version-options", "--plan", plan_path, "--purl", "requests").stdout)
        vers = [c["version"] for c in out[0]["version_options"]["candidates"]]
        assert vers == ["2.32.3"]            # the added 9.9.9 is gone, others untouched

    def test_remove_unknown_version_is_noop(self, plan_path):
        self._seed(plan_path)
        r = self._explore("--plan", plan_path, "--remove", "--purl", self.PURL, "--version", "1.2.3")
        assert r.returncode == 3, r.stderr   # distinct "nothing removed" code
        out = json.loads(_plan_cli("version-options", "--plan", plan_path, "--purl", "requests").stdout)
        vers = sorted(c["version"] for c in out[0]["version_options"]["candidates"])
        assert vers == ["2.32.3", "9.9.9"]   # nothing removed

    def test_remove_refuses_managed_candidate(self, plan_path):
        # 2.32.3 is a managed 'latest' candidate, not user-added -> remove must NOT drop it
        self._seed(plan_path)
        r = self._explore("--plan", plan_path, "--remove", "--purl", self.PURL, "--version", "2.32.3")
        assert r.returncode == 3, r.stderr   # nothing removed
        assert "managed candidate" in (r.stderr + r.stdout)
        out = json.loads(_plan_cli("version-options", "--plan", plan_path, "--purl", "requests").stdout)
        vers = sorted(c["version"] for c in out[0]["version_options"]["candidates"])
        assert vers == ["2.32.3", "9.9.9"]   # managed candidate preserved


class TestVersionPurl:
    """Both sides of a single-version diff are built bare and resolved by the scan TARGET. This
    replaced artifact mirroring, which guessed a wheel filename by string-swapping the version token
    and broke whenever the target version's tags differed (abi3 vs cp3xx, a manylinux bump)."""

    def test_strips_the_artifact_qualifier(self):
        out = _ev.version_purl(
            "pkg:pypi/requests@2.25.0?artifact=requests-2.25.0-py3-none-any.whl", "3.0.0")
        assert out == "pkg:pypi/requests@3.0.0"

    def test_strips_every_qualifier_not_just_artifact(self):
        out = _ev.version_purl(
            "pkg:pypi/lxml@6.1.0?artifact=lxml-6.1.0-cp311-x86_64.whl&arch=x86_64", "6.2.0")
        assert out == "pkg:pypi/lxml@6.2.0"

    def test_npm_scoped(self):
        assert _ev.version_purl("pkg:npm/%40babel/core@7.20.0", "7.24.0") == "pkg:npm/%40babel/core@7.24.0"

    def test_gem(self):
        assert _ev.version_purl("pkg:gem/rails@7.0.0", "7.1.0") == "pkg:gem/rails@7.1.0"

    def test_purl_without_a_version(self):
        assert _ev.version_purl("pkg:pypi/x?artifact=x.whl", "2.0") == "pkg:pypi/x@2.0"
class TestAddVersionNotFound:
    """`--add` errors (no row added) when rl-protect can't resolve the target version/artifact."""
    def test_add_errors_when_target_unresolved(self):
        from types import SimpleNamespace
        cur_purl = "pkg:pypi/requests@2.25.0?artifact=requests-2.25.0-py3-none-any.whl"
        # the scan only resolves the current version, never the target -> not found
        report = {"analysis": {"report": {"packages": [
            {"purl": cur_purl, "analysis": {"recommendation": "APPROVE", "assessment": {},
                                            "policy": {"violations": {}}, "vulnerabilities": {}}}]}}}

        class FakeScanner:
            def scan_purls(self, role, purls):
                return report

        pkg = {"purl": cur_purl, "manifest_id": TEST_MANIFEST_ID, "findings": [], "version_options": None}
        msgs = []
        args = SimpleNamespace(purl=cur_purl, version="3.0.0", plan=None)
        rc = _ev._add_one_version(args, [pkg], {}, FakeScanner(), msgs.append)
        assert rc == 2
        assert any("could not find" in m and "3.0.0" in m for m in msgs)

    def test_add_refuses_to_downgrade_managed_candidate(self):
        # adding a version that's already a managed (patch/minor/latest) candidate must NOT silently
        # convert it to a removable 'added' row
        from types import SimpleNamespace
        cur_purl = "pkg:pypi/requests@2.25.0?artifact=requests-2.25.0-py3-none-any.whl"
        tgt_purl = "pkg:pypi/requests@3.0.0?artifact=requests-3.0.0-py3-none-any.whl"
        report = {"analysis": {"report": {"packages": [
            {"purl": cur_purl, "analysis": {"recommendation": "APPROVE", "assessment": {},
                                            "policy": {"violations": {}}, "vulnerabilities": {}}},
            {"purl": tgt_purl, "analysis": {"recommendation": "APPROVE", "assessment": {},
                                            "policy": {"violations": {}}, "vulnerabilities": {}}}]}}}

        class FakeScanner:
            def scan_purls(self, role, purls):
                return report

        pkg = {"purl": cur_purl, "manifest_id": TEST_MANIFEST_ID, "findings": [],
               "version_options": {"current": {"version": "2.25.0"},
                                   "candidates": [{"role": "latest", "version": "3.0.0", "counts": {}}]}}
        msgs = []
        args = SimpleNamespace(purl=cur_purl, version="3.0.0", plan=None)
        rc = _ev._add_one_version(args, [pkg], {}, FakeScanner(), msgs.append)
        assert rc == 3
        assert any("already a latest candidate" in m for m in msgs)

    def test_add_rejects_mismatched_purl(self):
        # pasting a DIFFERENT package's purl into "add a version of X" must be rejected (not silently
        # coerced to X@<that version>). No scanner needed -- the guard returns first.
        from types import SimpleNamespace
        cur_purl = "pkg:npm/picomatch@2.3.1"
        pkg = {"purl": cur_purl, "manifest_id": TEST_MANIFEST_ID, "findings": [], "version_options": None}
        msgs = []
        args = SimpleNamespace(purl=cur_purl, version="pkg:npm/debug@4.4.2", plan=None)
        rc = _ev._add_one_version(args, [pkg], {}, None, msgs.append)
        assert rc == 2
        assert any("debug" in m and "picomatch" in m for m in msgs)


class TestAddVersionLimit:
    """`--add` refuses a new version once MAX_ADDED_VERSIONS user-added candidates exist (no scan)."""
    def test_add_refuses_past_limit(self):
        from types import SimpleNamespace
        cands = [{"role": "added", "version": f"9.0.{i}", "counts": {}}
                 for i in range(_ev.MAX_ADDED_VERSIONS)]
        pkg = {"purl": "pkg:pypi/requests@2.25.0", "manifest_id": TEST_MANIFEST_ID, "findings": [],
               "version_options": {"current": {"version": "2.25.0"}, "candidates": cands}}
        msgs = []
        args = SimpleNamespace(purl="pkg:pypi/requests@2.25.0", version="3.0.0", plan=None)
        # scanner=None: the limit check returns before any scan, so it is never touched
        rc = _ev._add_one_version(args, [pkg], {}, None, msgs.append)
        assert rc == 0
        assert any("limit" in m.lower() for m in msgs)


class TestActionableFilter:
    """--actionable scopes exploration to triage SURVIVORS: packages that still have an OPEN/exploitable
    CVE an upgrade could resolve. A not-reachable / accepted / resolved / TRIAGED-rollup package has
    nothing to upgrade for and is excluded (op_risk still covers it elsewhere)."""

    def _pkg(self, findings):
        return {"purl": "pkg:pypi/x@1.0", "manifest_id": "m", "findings": findings}

    def _vuln(self, state="exploitable", verdict="CONFIRMED", rem=None, exploit=None):
        return {"type": "vulnerability",
                "triage": {"verdict": verdict} if verdict is not None else None,
                "remediation": {"status": rem} if rem else None,
                "assessment": {"exploit": exploit or [],
                               "reachability": {"state": state} if state else {}}}

    def test_exploitable_is_actionable(self):
        assert _ev._needs_upgrade(self._pkg([self._vuln(state="exploitable")])) is True

    def test_untriaged_open_is_actionable(self):
        # verdict None + not not_affected -> still an open question worth exploring
        assert _ev._needs_upgrade(self._pkg([self._vuln(state=None, verdict=None)])) is True

    def test_not_reachable_is_not_actionable(self):
        assert _ev._needs_upgrade(self._pkg([self._vuln(state="not_affected")])) is False

    def test_accepted_is_not_actionable(self):
        assert _ev._needs_upgrade(self._pkg([self._vuln(state="exploitable", rem="accepted_risk")])) is False

    def test_resolved_is_not_actionable(self):
        assert _ev._needs_upgrade(self._pkg([self._vuln(state="exploitable", rem="resolved")])) is False

    def test_triaged_rollup_is_not_actionable(self):
        assert _ev._needs_upgrade(self._pkg([self._vuln(state="exploitable", exploit=["TRIAGED"])])) is False

    def test_mixed_one_exploitable_is_actionable(self):
        pkg = self._pkg([self._vuln(state="not_affected"), self._vuln(state="exploitable")])
        assert _ev._needs_upgrade(pkg) is True

    def test_only_policy_findings_not_actionable(self):
        # non-vulnerability findings don't drive an upgrade
        assert _ev._needs_upgrade(self._pkg([{"type": "hardening", "assessment": {}}])) is False


class TestCandidateTransfer:
    """_build_card applies the INSTALLED version's decisions to a candidate so they compare
    apples-to-apples: component_not_present is package-level (clears the whole candidate incl. new
    CVEs), same-id findings inherit our verdict, and genuinely-new findings go to needs_triage."""

    def _cur(self, findings):
        return findings

    def test_component_not_present_clears_whole_candidate(self):
        # installed version cleared as not-imported -> a candidate's NEW CVE is also unreachable
        cur = [{"id": "CVE-OLD", "type": "vulnerability",
                "assessment": {"reachability": {"state": "not_affected", "justification": "component_not_present"}}}]
        cand = {"purl": "pkg:pypi/x@2.0", "recommendation": "REJECT", "governance": [],
                "findings": [{"id": "CVE-NEW", "type": "vulnerability",
                              "triage": {"verdict": "CONFIRMED"},
                              "assessment": {"reachability": {"state": "exploitable"}}}]}
        card = _ev._build_card(cand, "2.0", "pypi", "x", set(), cur)
        r = (card["findings"][0]["assessment"]["reachability"])
        assert r["state"] == "not_affected" and r["justification"] == "component_not_present"
        assert card["needs_triage"] == []
        assert card["effective_status"] != "REJECT"          # recomputed from the transferred verdict

    def test_same_cve_inherits_verdict(self):
        cur = [{"id": "CVE-1", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                "assessment": {"reachability": {"state": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}}}]
        cand = {"purl": "pkg:pypi/x@2.0", "recommendation": "REJECT", "governance": [],
                "findings": [{"id": "CVE-1", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                              "assessment": {"reachability": {"state": "exploitable"}}}]}
        card = _ev._build_card(cand, "2.0", "pypi", "x", set(), cur)
        assert card["findings"][0]["assessment"]["reachability"]["state"] == "not_affected"
        assert card["needs_triage"] == []

    def test_new_cve_on_imported_package_needs_triage(self):
        # installed version cleared by a CVE-SPECIFIC reason (not package-level) -> a NEW candidate CVE
        # has no verdict to inherit and must be flagged for re-triage; it renders raw meanwhile.
        cur = [{"id": "CVE-1", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                "assessment": {"reachability": {"state": "not_affected", "justification": "no_tainted_dataflow_to_sink"}}}]
        cand = {"purl": "pkg:pypi/x@2.0", "recommendation": "REJECT", "governance": [],
                "findings": [{"id": "CVE-2", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                              "assessment": {"reachability": {"state": "exploitable"}}}]}
        card = _ev._build_card(cand, "2.0", "pypi", "x", set(), cur)
        assert card["needs_triage"] == ["CVE-2"]             # genuinely new, un-inheritable
        assert card["findings"][0]["assessment"]["reachability"]["state"] == "exploitable"  # left raw


class TestAddUsesTargetSelection:
    """--add scans a bare current/target purl PAIR and lets the recipe target select each artifact,
    so the two sides are comparable by construction."""

    def _run_capture(self, cur_purl, version_arg):
        from types import SimpleNamespace
        captured = {}
        msgs = []

        class _Stop(Exception):
            pass

        class FakeScanner:
            target = None

            def scan_purls(self, role, purls):
                captured["purls"] = list(purls)
                raise _Stop()

        pkg = {"purl": cur_purl, "manifest_id": TEST_MANIFEST_ID, "findings": [], "version_options": None}
        args = SimpleNamespace(purl=cur_purl, version=version_arg, plan=None)
        try:
            _ev._add_one_version(args, [pkg], {}, FakeScanner(), msgs.append)
        except _Stop:
            pass
        return captured.get("purls") or [], msgs

    def test_both_sides_are_bare_purls(self):
        cur = "pkg:pypi/cryptography@46.0.5?artifact=cryptography-46.0.5-cp314-cp314t-win_amd64.whl"
        purls, _ = self._run_capture(cur, "45.0.7")
        assert purls == ["pkg:pypi/cryptography@46.0.5", "pkg:pypi/cryptography@45.0.7"]

    def test_pasted_artifact_is_ignored_but_announced(self):
        # The escape hatch is gone: honouring one pasted filename would make that row incomparable
        # with the rest of the switcher. It must not be dropped SILENTLY.
        cur = "pkg:pypi/cryptography@46.0.5?artifact=cryptography-46.0.5-cp314-cp314t-win_amd64.whl"
        pasted = "pkg:pypi/cryptography@45.0.7?artifact=cryptography-45.0.7-cp311-abi3-win_amd64.whl"
        purls, msgs = self._run_capture(cur, pasted)
        assert purls[1] == "pkg:pypi/cryptography@45.0.7"
        assert any("ignoring the pinned artifact" in m and "set-target" in m for m in msgs)

    def test_pasted_purl_for_another_package_still_rejected(self):
        cur = "pkg:pypi/cryptography@46.0.5"
        purls, msgs = self._run_capture(cur, "pkg:pypi/requests@2.32.4")
        assert purls == []
        assert any("not cryptography" in m for m in msgs)
_TARGET = {"python": "3.12", "os": "linux", "arch": "x86_64", "libc": "glibc"}
_TARGET_ARM = {"python": "3.12", "os": "linux", "arch": "arm64", "libc": "musl"}


def _scanner(tmp_path, target=None, **recipe):
    r = {"check_deps": "release", "transitive_depth": None, **recipe}
    if target is not None:
        r["target"] = target
    return _ev.Scanner("rl-protect", r, None, tmp_path / "cache", None, False, lambda *_: None)


class TestScannerTarget:
    def test_target_flags_come_from_the_recipe(self, tmp_path):
        assert _scanner(tmp_path, _TARGET).target_flags == [
            "--target-python=3.12", "--target-os=linux", "--target-arch=x86_64",
            "--target-libc=glibc"]

    def test_no_target_no_flags(self, tmp_path):
        assert _scanner(tmp_path).target_flags == []

    def test_selection_is_pypi_only(self, tmp_path):
        s = _scanner(tmp_path, _TARGET)
        assert s._target_args("pypi") and s._target_args("purl")
        assert s._target_args("npm") == [] and s._target_args("gem") == []

    def test_cache_key_includes_the_target(self, tmp_path):
        # The same manifest under a different target resolves DIFFERENT artifacts; without the target
        # in the key a target change would silently serve a cross-target cached scan.
        text = "requests==2.25.0\n"
        untargeted = _scanner(tmp_path)._key("pypi", text)
        linux = _scanner(tmp_path, _TARGET)._key("pypi", text)
        arm = _scanner(tmp_path, _TARGET_ARM)._key("pypi", text)
        assert len({untargeted, linux, arm}) == 3

    def test_cache_key_stable_for_same_target(self, tmp_path):
        text = "requests==2.25.0\n"
        assert _scanner(tmp_path, _TARGET)._key("pypi", text) == _scanner(tmp_path, dict(_TARGET))._key("pypi", text)


def _pkg(purl):
    return {"purl": purl}


class TestTargetSkew:
    """An unsatisfiable target does not fail the scan -- it drops selection and returns a bare purl
    (measured). One side selected + one side bare == the two scans describe different files."""

    CUR = "pkg:pypi/x@1.0?artifact=x-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"
    CAND = "pkg:pypi/x@2.0?artifact=x-2.0-cp312-cp312-manylinux_2_17_x86_64.whl"

    def test_both_selected_is_not_skew(self):
        assert _ev._target_skew(_pkg(self.CUR), _pkg(self.CAND), _TARGET) is False

    def test_candidate_missed_is_skew(self):
        assert _ev._target_skew(_pkg(self.CUR), _pkg("pkg:pypi/x@2.0"), _TARGET) is True

    def test_baseline_missed_is_skew(self):
        assert _ev._target_skew(_pkg("pkg:pypi/x@1.0"), _pkg(self.CAND), _TARGET) is True

    def test_both_bare_is_not_skew(self):
        assert _ev._target_skew(_pkg("pkg:pypi/x@1.0"), _pkg("pkg:pypi/x@2.0"), _TARGET) is False

    def test_no_target_never_skews(self):
        assert _ev._target_skew(_pkg(self.CUR), _pkg("pkg:pypi/x@2.0"), None) is False

    def test_non_pypi_never_skews(self):
        # selection is PyPI-only, so an npm pair cannot be skewed by definition
        assert _ev._target_skew(_pkg("pkg:npm/react@1.0"), _pkg("pkg:npm/react@2.0"), _TARGET) is False


class TestSkewAdjust:
    def test_no_skew_passes_through(self):
        assert _ev._skew_adjust(False, ["CVE-1"], ["CVE-2"], ["CVE-3"]) == (["CVE-1"], ["CVE-2"], ["CVE-3"])

    def test_skew_demotes_claims_to_not_evaluated(self):
        resolves, residual, not_eval = _ev._skew_adjust(True, ["CVE-1"], ["CVE-2"], ["CVE-3"])
        assert resolves == [] and residual == []
        assert not_eval == ["CVE-1", "CVE-2", "CVE-3"]

    def test_skew_never_clears_only_warns(self):
        # `introduces` is deliberately NOT passed through this helper: a newly appearing risk still
        # surfaces, so the adjustment can only warn, never clear.
        _, _, not_eval = _ev._skew_adjust(True, ["CVE-1"], [], [])
        assert "CVE-1" in not_eval
